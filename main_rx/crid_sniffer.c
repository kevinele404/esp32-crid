/**
 * crid_sniffer.c — Wi-Fi Sniffer 模块 (稳定版)
 * 
 * 修复：
 *   - Wi-Fi promiscuous callback uses task-context queue API
 *   - decodeMessagePack 调用修正（正确指针）
 *   - 修正 ODID payload 偏移（跳过 Message Counter）
 *   - IE 遍历结构化跳转
 *   - 移除 ISR 中的日志
 *   - 消除 type-limits 警告（直接赋值）
 */

#include <string.h>
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi_types.h"
#include "freertos/task.h"
#include "crid_sniffer.h"
#include "crid_json.h"
#include "opendroneid.h"

/* ================================================================
 MAC 地址调试过滤器
 ================================================================ */
#define DEBUG_MAC_FILTER_ENABLED    0   
#ifndef DEBUG_MAC_FILTER_ENABLED
static const uint8_t debug_target_mac[6] = {
    0x24, 0x0A, 0xC4, 0x12, 0x34, 0x56  
};
#define DEBUG_MAC_PREFIX_LEN        6   
#endif

/* ---- 模块内部状态 ---- */
static QueueHandle_t g_sniffer_queue = NULL;
static sniffer_stats_t g_stats;
static const char *TAG = "WIFI_SNIFFER";

/* ---- 中国大陆 2.4GHz 信道轮询配置 ---- */
#ifndef SCAN_CHANNEL_MIN
#define SCAN_CHANNEL_MIN 1
#endif
#ifndef SCAN_CHANNEL_MAX
#define SCAN_CHANNEL_MAX 13
#endif
#ifndef SCAN_CHANNEL_DWELL_MS
#define SCAN_CHANNEL_DWELL_MS 300
#endif

/* ================================================================
 Debug 辅助 (仅在任务/初始化中使用)
 ================================================================ */
#if PARSER_DEBUG_HEX_DUMP
static void hex_dump(const char *tag, const char *prefix, const uint8_t *data, uint8_t len) {
    char line[128];
    int pos = 0;
    pos += snprintf(line + pos, sizeof(line) - pos, "%s [%u]  ", prefix, len);
    for (int i = 0; i < len; i++) {
        pos += snprintf(line + pos, sizeof(line) - pos, "%02X ", data[i]);
        if ((i + 1) % 16 == 0 && i + 1 < len) {
            ESP_LOGI(tag, "%s", line);
            pos = snprintf(line, sizeof(line), "        ");
        }
    }
    if (pos > 0) ESP_LOGI(tag, "%s", line);
}
#endif

/* ================================================================
 ISR 回调
 ================================================================ */
static void wifi_sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
    g_stats.total_packets++;
    if (type != WIFI_PKT_MGMT) return;
    g_stats.mgmt_frames++;

    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
    uint8_t rx_channel = pkt->rx_ctrl.channel;
    if (rx_channel >= SCAN_CHANNEL_MIN && rx_channel <= SCAN_CHANNEL_MAX)
        g_stats.channel_mgmt[rx_channel]++;
    uint16_t actual_len = pkt->rx_ctrl.sig_len;   // 不含 FCS

    if (actual_len < 24) return;

    wifi_mac_hdr_t *hdr = (wifi_mac_hdr_t *)pkt->payload;

    uint8_t type_field = (hdr->frame_ctrl & 0x0C) >> 2;
    uint8_t subtype    = (hdr->frame_ctrl & 0xF0) >> 4;
    if (type_field != 0) return;

    // NAN Remote ID Action Frame: Category 0x04 / Action 0x09 / OUI 50:6F:9A / Type 0x13.
    if (subtype == 13) {
        if (actual_len < 30) return;
        const uint8_t *body = pkt->payload + 24;
        if (body[0] != 0x04 || body[1] != 0x09 ||
            body[2] != 0x50 || body[3] != 0x6F ||
            body[4] != 0x9A || body[5] != 0x13) return;

        g_stats.rid_detections++;
        ODID_UAS_Data uas_data;
        odid_initUasData(&uas_data);
        char source_mac[6] = {0};
        int decode_ret = odid_wifi_receive_message_pack_nan_action_frame(
            &uas_data, source_mac, pkt->payload, actual_len);
        if (decode_ret == 0) {
            uint8_t pack_buf[sizeof(ODID_MessagePack_encoded)];
            int pack_len = odid_message_build_pack(&uas_data, pack_buf, sizeof(pack_buf));
            if (pack_len > 0 && pack_len <= (int)sizeof(((sniffer_msg_t *)0)->data)) {
                sniffer_msg_t msg;
                memset(&msg, 0, sizeof(msg));
                memcpy(msg.src_mac, source_mac, sizeof(msg.src_mac));
                msg.rssi = pkt->rx_ctrl.rssi;
                msg.channel = pkt->rx_ctrl.channel;
                msg.timestamp_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
                msg.is_rid = true;
                msg.msg_type = MSG_TYPE_RID;
                msg.oui[0] = 0x50; msg.oui[1] = 0x6F; msg.oui[2] = 0x9A;
                msg.oui_type = 0x13;
                msg.has_vendor_ie = true;
                memcpy(msg.data, pack_buf, (size_t)pack_len);
                msg.data_len = (uint16_t)pack_len;
                g_stats.rid_decode_successes++;
                if (xQueueSend(g_sniffer_queue, &msg, 0) != pdTRUE) g_stats.queue_overflows++;
            } else {
                g_stats.rid_decode_failures++;
            }
        } else {
            g_stats.rid_decode_failures++;
        }
        return;
    }

    if (subtype != 8 && subtype != 5) return;
    if (actual_len < 36) return;
    if (subtype == 8) g_stats.beacon_count++;

    uint8_t *ie_ptr = pkt->payload + 36;
    uint16_t ie_total_len = actual_len - 36;

    uint8_t ssid[33] = {0};
    uint8_t ssid_len = 0;
    bool has_rid_ie = false;
    uint16_t i = 0;

    // ---------- 结构化 IE 遍历 ----------
    while (i + 2 <= ie_total_len) {
        uint8_t id  = ie_ptr[i];
        uint8_t len = ie_ptr[i + 1];
        if (i + 2 + len > ie_total_len) break;

        // 处理 Vendor IE (ID=0xDD)
        if (id == 0xDD) {
            if (len >= 5) {  // OUI(3) + Type(1) + Counter(1) 至少
                uint8_t oui0 = ie_ptr[i + 2];
                uint8_t oui1 = ie_ptr[i + 3];
                uint8_t oui2 = ie_ptr[i + 4];
                uint8_t oui_type = ie_ptr[i + 5];

                if (IS_RID_OUI(oui0, oui1, oui2) && oui_type == 0x0D) {
                    has_rid_ie = true;
                    g_stats.rid_detections++;

                    // 【修正】跳过 ID+Len+OUI+Type+Counter = 7 字节
                    uint8_t *odid_payload = &ie_ptr[i + 7];
                    // 有效数据长度 = Len - 5 (OUI+Type+Counter)
                    uint8_t odid_len = len - 5;

                    // 调用 OpenDroneID 库解码
                    ODID_UAS_Data uas_data;
                    memset(&uas_data, 0, sizeof(uas_data));
                    int decode_ret = decodeMessagePack(&uas_data, (ODID_MessagePack_encoded *)odid_payload);

                    if (decode_ret >= 0) {
                        g_stats.rid_decode_successes++;
                        sniffer_msg_t msg;
                        memset(&msg, 0, sizeof(msg));

                        memcpy(msg.src_mac, hdr->addr2, 6);
                        msg.rssi = pkt->rx_ctrl.rssi;
                        msg.channel = pkt->rx_ctrl.channel;
                        msg.timestamp_ms = (uint32_t)(xTaskGetTickCount() * portTICK_PERIOD_MS);
                        msg.is_rid = true;
                        msg.msg_type = MSG_TYPE_RID;
                        msg.oui[0] = oui0; msg.oui[1] = oui1; msg.oui[2] = oui2;
                        msg.oui_type = oui_type;
                        msg.has_vendor_ie = true;

                        memcpy(msg.ssid, ssid, ssid_len);
                        msg.ssid_len = ssid_len;

                        // 复制 ODID 原始数据（odid_len 最大 250，msg.data 至少 256 字节，安全）
                        uint16_t copy_len = odid_len;
                        memcpy(msg.data, odid_payload, copy_len);
                        msg.data_len = copy_len;

                        if (xQueueSend(g_sniffer_queue, &msg, 0) != pdTRUE)
                            g_stats.queue_overflows++;
                    } else {
                        g_stats.rid_decode_failures++;
                    }
                    break;  // 一个帧只应有一个 RID IE
                } else {
                    g_stats.non_rid_vendor_ie++;
                }
            }
        }
        // 处理 SSID IE (ID=0x00)
        else if (id == 0x00 && ssid_len == 0) {
            if (len <= 32) {
                ssid_len = len;
                if (ssid_len > 0) {
                    memcpy(ssid, &ie_ptr[i + 2], ssid_len);
                }
            }
        }

        i += 2 + len;
    }

    // ---------- 无 Vendor IE 的 Beacon 采样 ----------
    static uint32_t s_beacon_no_vendor_count = 0;
    if (subtype == 8 && !has_rid_ie) {
        s_beacon_no_vendor_count++;
        if ((s_beacon_no_vendor_count & 0x7F) == 0) {
            sniffer_msg_t msg;
            memset(&msg, 0, sizeof(msg));
            memcpy(msg.src_mac, hdr->addr2, 6);
            msg.rssi = pkt->rx_ctrl.rssi;
            msg.channel = pkt->rx_ctrl.channel;
            msg.timestamp_ms = (uint32_t)(xTaskGetTickCountFromISR() * portTICK_PERIOD_MS);
            msg.is_rid = false;
            msg.msg_type = MSG_TYPE_BEACON_NO_VENDOR;
            msg.has_vendor_ie = false;
            memcpy(msg.ssid, ssid, ssid_len);
            msg.ssid_len = ssid_len;

            if (xQueueSend(g_sniffer_queue, &msg, 0) != pdTRUE) g_stats.queue_overflows++;
        }
    }
}

/* ---- 1～13 信道自动轮询任务 ---- */
static void channel_scan_task(void *pvParameter) {
    (void)pvParameter;
    char msg[96];
    snprintf(msg, sizeof(msg), "Wi-Fi channel scan started: CH%d-CH%d, dwell %d ms",
             SCAN_CHANNEL_MIN, SCAN_CHANNEL_MAX, SCAN_CHANNEL_DWELL_MS);
    json_debug("RID_SNIFF", msg);

    uint8_t channel = SCAN_CHANNEL_MIN;
    while (1) {
        esp_err_t ret = esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
        if (ret == ESP_OK) {
            g_stats.current_channel = channel;
        } else {
            snprintf(msg, sizeof(msg), "Failed to set channel %u: %s",
                     (unsigned)channel, esp_err_to_name(ret));
            json_warning("RID_SNIFF", msg);
        }
        vTaskDelay(pdMS_TO_TICKS(SCAN_CHANNEL_DWELL_MS));
        channel++;
        if (channel > SCAN_CHANNEL_MAX) channel = SCAN_CHANNEL_MIN;
    }
}

/* ---- 公开接口 ---- */
QueueHandle_t crid_sniffer_get_queue(void) {
    return g_sniffer_queue;
}

sniffer_stats_t *crid_sniffer_get_stats(void) {
    return &g_stats;
}

esp_err_t crid_sniffer_init(void) {
    memset(&g_stats, 0, sizeof(g_stats));
    char err[64];

    ESP_LOGI(TAG, "Initializing Wi-Fi Sniffer...");

    g_sniffer_queue = xQueueCreate(SNIFFER_QUEUE_SIZE, sizeof(sniffer_msg_t));
    if (g_sniffer_queue == NULL) {
        json_error("RID_SNIFF", "Failed to create sniffer queue!");
        return ESP_ERR_NO_MEM;
    }

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_err_t ret = esp_wifi_init(&cfg);
    if (ret != ESP_OK) {
        snprintf(err, sizeof(err), "Wi-Fi init failed: %s", esp_err_to_name(ret));
        json_error("RID_SNIFF", err);
        return ret;
    }

    ret = esp_wifi_set_mode(WIFI_MODE_NULL);
    if (ret != ESP_OK) {
        snprintf(err, sizeof(err), "Wi-Fi mode failed: %s", esp_err_to_name(ret));
        json_error("RID_SNIFF", err);
        return ret;
    }

    ret = esp_wifi_start();
    if (ret != ESP_OK) {
        snprintf(err, sizeof(err), "Wi-Fi start failed: %s", esp_err_to_name(ret));
        json_error("RID_SNIFF", err);
        return ret;
    }

    wifi_country_t country = {
        .cc = "CN",
        .schan = SCAN_CHANNEL_MIN,
        .nchan = SCAN_CHANNEL_MAX - SCAN_CHANNEL_MIN + 1,
        .max_tx_power = 20,
        .policy = WIFI_COUNTRY_POLICY_MANUAL,
    };
    ret = esp_wifi_set_country(&country);
    if (ret != ESP_OK) {
        snprintf(err, sizeof(err), "Set CN Wi-Fi country failed: %s", esp_err_to_name(ret));
        json_error("RID_SNIFF", err);
        return ret;
    }

    esp_wifi_set_promiscuous_rx_cb(wifi_sniffer_cb);

    wifi_promiscuous_filter_t filter = {
        .filter_mask = WIFI_PROMIS_FILTER_MASK_ALL
    };
    esp_wifi_set_promiscuous_filter(&filter);

    ret = esp_wifi_set_promiscuous(true);
    if (ret != ESP_OK) {
        snprintf(err, sizeof(err), "Promiscuous mode failed: %s", esp_err_to_name(ret));
        json_error("RID_SNIFF", err);
        return ret;
    }

    ret = esp_wifi_set_channel(SCAN_CHANNEL_MIN, WIFI_SECOND_CHAN_NONE);
    if (ret != ESP_OK) {
        snprintf(err, sizeof(err), "Set initial channel failed: %s", esp_err_to_name(ret));
        json_error("RID_SNIFF", err);
        return ret;
    }

    g_stats.current_channel = SCAN_CHANNEL_MIN;
    snprintf(err, sizeof(err), "Wi-Fi monitor mode enabled, promiscuous ON, scanning channels %d-%d", SCAN_CHANNEL_MIN, SCAN_CHANNEL_MAX);
    json_debug("RID_SNIFF", err);

    return ESP_OK;
}

void crid_sniffer_start_channel_scan(void) {
    xTaskCreate(channel_scan_task, "ch_scan",
                CH_HOLD_TASK_STACK, NULL, CH_HOLD_TASK_PRIO, NULL);
}