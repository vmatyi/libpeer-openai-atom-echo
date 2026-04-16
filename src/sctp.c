#include <stdlib.h>
#include <string.h>

#include "dtls_srtp.h"
#include "sctp.h"
#include "utils.h"
#if CONFIG_USE_USRSCTP
#include <usrsctp.h>
#endif

#if !CONFIG_USE_USRSCTP
static unsigned sctp_rx_packet_count;
static unsigned sctp_rx_chunk_count;
static unsigned sctp_rx_data_count;
static unsigned sctp_tx_packet_count;
static unsigned sctp_tx_user_message_count;

static const char* sctp_chunk_type_name(uint8_t type) {
  switch (type) {
    case SCTP_DATA:
      return "DATA";
    case SCTP_INIT:
      return "INIT";
    case SCTP_INIT_ACK:
      return "INIT_ACK";
    case SCTP_SACK:
      return "SACK";
    case SCTP_HEARTBEAT:
      return "HEARTBEAT";
    case SCTP_HEARTBEAT_ACK:
      return "HEARTBEAT_ACK";
    case SCTP_ABORT:
      return "ABORT";
    case SCTP_SHUTDOWN:
      return "SHUTDOWN";
    case SCTP_SHUTDOWN_ACK:
      return "SHUTDOWN_ACK";
    case SCTP_ERROR:
      return "ERROR";
    case SCTP_COOKIE_ECHO:
      return "COOKIE_ECHO";
    case SCTP_COOKIE_ACK:
      return "COOKIE_ACK";
    case SCTP_ECNE:
      return "ECNE";
    case SCTP_CWR:
      return "CWR";
    case SCTP_SHUTDOWN_COMPLETE:
      return "SHUTDOWN_COMPLETE";
    case SCTP_AUTH:
      return "AUTH";
    case SCTP_ASCONF_ACK:
      return "ASCONF_ACK";
    case SCTP_ASCONF:
      return "ASCONF";
    case SCTP_FORWARD_TSN:
      return "FORWARD_TSN";
    default:
      return "UNKNOWN";
  }
}

static const char* sctp_ppid_name(uint32_t ppid) {
  switch (ppid) {
    case DATA_CHANNEL_PPID_CONTROL:
      return "CONTROL";
    case DATA_CHANNEL_PPID_DOMSTRING:
      return "DOMSTRING";
    case DATA_CHANNEL_PPID_BINARY:
      return "BINARY";
    case DATA_CHANNEL_PPID_DOMSTRING_PARTIAL:
      return "DOMSTRING_PARTIAL";
    case DATA_CHANNEL_PPID_BINARY_PARTIAL:
      return "BINARY_PARTIAL";
    default:
      return "UNKNOWN";
  }
}

static void sctp_log_bytes(const char* label, const uint8_t* data, size_t len) {
  const size_t dump_len = len < 20 ? len : 20;
  char hex[3 * 20 + 1];
  char* out = hex;

  for (size_t i = 0; i < dump_len; i++) {
    snprintf(out, 4, "%02x ", data[i]);
    out += 3;
  }
  *out = '\0';

  LOGI("%s first %u/%u bytes: %s", label, (unsigned)dump_len, (unsigned)len, hex);
}

static void sctp_log_abort_causes(SctpChunkCommon* abort_chunk) {
  uint16_t chunk_length = ntohs(abort_chunk->length);
  size_t pos = sizeof(SctpChunkCommon);

  if (chunk_length <= sizeof(SctpChunkCommon)) {
    LOGE("SCTP_ABORT has no cause parameters");
    return;
  }

  while (pos + 4 <= chunk_length) {
    uint8_t* cause = (uint8_t*)abort_chunk + pos;
    uint16_t cause_code = ntohs(*(uint16_t*)cause);
    uint16_t cause_length = ntohs(*(uint16_t*)(cause + 2));

    LOGE("SCTP_ABORT cause code=%u length=%u", cause_code, cause_length);
    if (cause_length < 4 || pos + cause_length > chunk_length) {
      sctp_log_bytes("SCTP_ABORT malformed cause", cause, chunk_length - pos);
      break;
    }
    sctp_log_bytes("SCTP_ABORT cause", cause, cause_length);
    pos += ALIGN32(cause_length);
  }
}

void sctp_parse_data_channel_open(Sctp* sctp, uint16_t sid, char* data, size_t length);

static int sctp_tsn_after(uint32_t a, uint32_t b) {
  return (int32_t)(a - b) > 0;
}

static void sctp_set_remote_initial_tsn(Sctp* sctp, uint32_t initial_tsn) {
  if (sctp->remote_tsn_initialized) {
    return;
  }

  sctp->remote_cumulative_tsn = initial_tsn - 1;
  sctp->remote_tsn_initialized = 1;
  LOGI("SCTP remote initial_tsn=%lu cumulative_tsn=%lu",
       (unsigned long)initial_tsn, (unsigned long)sctp->remote_cumulative_tsn);
}

static int sctp_mark_connected(Sctp* sctp, const char* reason) {
  if (sctp->connected) {
    return 0;
  }

  sctp->connected = 1;
  LOGI("SCTP connected after %s", reason);
  return 1;
}

static int sctp_should_notify_open(Sctp* sctp) {
  if (!sctp->connected || sctp->open_notified) {
    return 0;
  }

  sctp->open_notified = 1;
  return 1;
}

static void sctp_rx_reassembly_reset(Sctp* sctp) {
  memset(&sctp->rx_reassembly, 0, sizeof(sctp->rx_reassembly));
}

static void sctp_deliver_message(Sctp* sctp, uint16_t sid, uint32_t ppid, const uint8_t* data, size_t len) {
  switch (ppid) {
    case DATA_CHANNEL_PPID_CONTROL:
      if (len > 0) {
        sctp_parse_data_channel_open(sctp, sid, (char*)data, len);
      }
      break;

    case DATA_CHANNEL_PPID_DOMSTRING:
    case DATA_CHANNEL_PPID_BINARY:
    case DATA_CHANNEL_PPID_DOMSTRING_PARTIAL:
    case DATA_CHANNEL_PPID_BINARY_PARTIAL:
      if (sctp->onmessage) {
        if (len > SCTP_RX_REASSEMBLY_MAX) {
          LOGE("SCTP datachannel message too large len=%u max=%u ppid=%lu(%s)",
               (unsigned)len, SCTP_RX_REASSEMBLY_MAX, (unsigned long)ppid, sctp_ppid_name(ppid));
          return;
        }
        memcpy(sctp->rx_delivery, data, len);
        sctp->rx_delivery[len] = '\0';
        sctp->onmessage(sctp->rx_delivery, len, sctp->userdata, sid);
      }
      break;

    default:
      LOGW("SCTP dropping unsupported PPID %lu(%s) len=%u",
           (unsigned long)ppid, sctp_ppid_name(ppid), (unsigned)len);
      break;
  }
}

static int sctp_rx_reassembly_append(Sctp* sctp, const uint8_t* data, size_t len) {
  if (sctp->rx_reassembly.len + len > SCTP_RX_REASSEMBLY_MAX) {
    LOGE("SCTP fragmented message too large current=%u add=%u max=%u",
         (unsigned)sctp->rx_reassembly.len, (unsigned)len, SCTP_RX_REASSEMBLY_MAX);
    sctp_rx_reassembly_reset(sctp);
    return -1;
  }

  memcpy(sctp->rx_reassembly.data + sctp->rx_reassembly.len, data, len);
  sctp->rx_reassembly.len += len;
  return 0;
}

static int sctp_is_complete_user_message(uint32_t ppid, uint8_t flags) {
  if ((flags & 0x03) != 0x03) {
    return 0;
  }

  return ppid == DATA_CHANNEL_PPID_DOMSTRING ||
         ppid == DATA_CHANNEL_PPID_BINARY ||
         ppid == DATA_CHANNEL_PPID_DOMSTRING_PARTIAL ||
         ppid == DATA_CHANNEL_PPID_BINARY_PARTIAL;
}

static void sctp_process_ordered_data_chunk(Sctp* sctp,
                                            uint16_t sid,
                                            uint16_t ssn,
                                            uint32_t ppid,
                                            uint8_t flags,
                                            const uint8_t* data,
                                            size_t len) {
  const int is_begin = (flags & 0x02) != 0;
  const int is_end = (flags & 0x01) != 0;

  if (is_begin && is_end) {
    sctp_deliver_message(sctp, sid, ppid, data, len);
    return;
  }

  if (is_begin) {
    if (sctp->rx_reassembly.active) {
      LOGW("SCTP replacing incomplete fragmented message sid=%u ssn=%u len=%u",
           sctp->rx_reassembly.sid, sctp->rx_reassembly.ssn, (unsigned)sctp->rx_reassembly.len);
    }
    sctp_rx_reassembly_reset(sctp);
    sctp->rx_reassembly.active = 1;
    sctp->rx_reassembly.sid = sid;
    sctp->rx_reassembly.ssn = ssn;
    sctp->rx_reassembly.ppid = ppid;
    sctp_rx_reassembly_append(sctp, data, len);
    return;
  }

  if (!sctp->rx_reassembly.active ||
      sctp->rx_reassembly.sid != sid ||
      sctp->rx_reassembly.ssn != ssn ||
      sctp->rx_reassembly.ppid != ppid) {
    LOGW("SCTP dropping fragment without matching start sid=%u ssn=%u ppid=%lu(%s) flags=0x%02x len=%u",
         sid, ssn, (unsigned long)ppid, sctp_ppid_name(ppid), flags, (unsigned)len);
    return;
  }

  if (sctp_rx_reassembly_append(sctp, data, len) < 0) {
    return;
  }

  if (is_end) {
    sctp_deliver_message(sctp, sid, ppid, sctp->rx_reassembly.data, sctp->rx_reassembly.len);
    sctp_rx_reassembly_reset(sctp);
  }
}

static SctpRxQueuedData* sctp_find_queued_tsn(Sctp* sctp, uint32_t tsn) {
  for (int i = 0; i < SCTP_RX_QUEUE_SIZE; i++) {
    if (sctp->rx_queue[i].used && sctp->rx_queue[i].tsn == tsn) {
      return &sctp->rx_queue[i];
    }
  }
  return NULL;
}

static void sctp_rx_queue_clear_slot(Sctp* sctp, SctpRxQueuedData* slot) {
  if (!slot || !slot->used) {
    return;
  }

  if (slot->data) {
    if (sctp->rx_queue_bytes >= slot->len) {
      sctp->rx_queue_bytes -= slot->len;
    } else {
      sctp->rx_queue_bytes = 0;
    }
    free(slot->data);
  }
  memset(slot, 0, sizeof(*slot));
}

static void sctp_rx_queue_reset(Sctp* sctp) {
  for (int i = 0; i < SCTP_RX_QUEUE_SIZE; i++) {
    sctp_rx_queue_clear_slot(sctp, &sctp->rx_queue[i]);
  }
  sctp->rx_queue_bytes = 0;
}

static SctpRxQueuedData* sctp_find_queue_slot_for_tsn(Sctp* sctp, uint32_t tsn) {
  for (int i = 0; i < SCTP_RX_QUEUE_SIZE; i++) {
    if (!sctp->rx_queue[i].used) {
      return &sctp->rx_queue[i];
    }
  }

  uint32_t incoming_distance = tsn - sctp->remote_cumulative_tsn;
  int farthest_index = -1;
  uint32_t farthest_distance = 0;

  for (int i = 0; i < SCTP_RX_QUEUE_SIZE; i++) {
    uint32_t distance = sctp->rx_queue[i].tsn - sctp->remote_cumulative_tsn;
    if (farthest_index < 0 || sctp_tsn_after(distance, farthest_distance)) {
      farthest_index = i;
      farthest_distance = distance;
    }
  }

  if (farthest_index >= 0 && incoming_distance < farthest_distance) {
    LOGW("SCTP rx queue full; replacing far tsn=%lu distance=%lu with nearer tsn=%lu distance=%lu cumulative=%lu",
         (unsigned long)sctp->rx_queue[farthest_index].tsn,
         (unsigned long)farthest_distance,
         (unsigned long)tsn,
         (unsigned long)incoming_distance,
         (unsigned long)sctp->remote_cumulative_tsn);
    sctp_rx_queue_clear_slot(sctp, &sctp->rx_queue[farthest_index]);
    return &sctp->rx_queue[farthest_index];
  }

  return NULL;
}

static void sctp_queue_data_chunk(Sctp* sctp, SctpDataChunk* data_chunk) {
  uint16_t chunk_len = ntohs(data_chunk->length);
  uint32_t tsn = ntohl(data_chunk->tsn);
  size_t payload_len = chunk_len > sizeof(SctpDataChunk) ? chunk_len - sizeof(SctpDataChunk) : 0;

  if (!sctp->remote_tsn_initialized) {
    LOGW("SCTP DATA arrived before remote initial TSN; initializing from tsn=%lu",
         (unsigned long)tsn);
    sctp_set_remote_initial_tsn(sctp, tsn);
  }

  if (!sctp_tsn_after(tsn, sctp->remote_cumulative_tsn)) {
    LOGW("SCTP duplicate/old DATA tsn=%lu cumulative=%lu",
         (unsigned long)tsn, (unsigned long)sctp->remote_cumulative_tsn);
    return;
  }

  if (payload_len > SCTP_RX_DATA_MAX) {
    LOGE("SCTP DATA payload too large tsn=%lu payload=%u max=%u",
         (unsigned long)tsn, (unsigned)payload_len, SCTP_RX_DATA_MAX);
    return;
  }

  if (sctp_find_queued_tsn(sctp, tsn)) {
    LOGW("SCTP duplicate queued DATA tsn=%lu", (unsigned long)tsn);
    return;
  }

  uint16_t sid = ntohs(data_chunk->sid);
  uint16_t ssn = ntohs(data_chunk->sqn);
  uint32_t ppid = ntohl(data_chunk->ppid);
  uint8_t flags = data_chunk->iube;
  int complete_user_message = sctp_is_complete_user_message(ppid, flags);

  SctpRxQueuedData* slot = sctp_find_queue_slot_for_tsn(sctp, tsn);
  if (!slot) {
    LOGW("SCTP rx queue full; dropping far tsn=%lu cumulative=%lu",
         (unsigned long)tsn, (unsigned long)sctp->remote_cumulative_tsn);
    return;
  }

  uint8_t* payload = NULL;
  if (complete_user_message) {
    sctp_deliver_message(sctp, sid, ppid, data_chunk->data, payload_len);
  } else if (payload_len > 0) {
    if (sctp->rx_queue_bytes + payload_len > SCTP_RX_QUEUE_BYTES_MAX) {
      LOGE("SCTP rx queue byte budget full; dropping tsn=%lu payload=%u queued_bytes=%u max=%u slots=%u",
           (unsigned long)tsn, (unsigned)payload_len,
           (unsigned)sctp->rx_queue_bytes, SCTP_RX_QUEUE_BYTES_MAX, SCTP_RX_QUEUE_SIZE);
      return;
    }
    payload = (uint8_t*)malloc(payload_len);
    if (!payload) {
      LOGE("SCTP rx queue payload allocation failed tsn=%lu payload=%u queued_bytes=%u slots=%u",
           (unsigned long)tsn, (unsigned)payload_len,
           (unsigned)sctp->rx_queue_bytes, SCTP_RX_QUEUE_SIZE);
      return;
    }
    memcpy(payload, data_chunk->data, payload_len);
  }

  slot->used = 1;
  slot->tsn = tsn;
  slot->sid = sid;
  slot->ssn = ssn;
  slot->ppid = ppid;
  slot->flags = flags;
  slot->delivered = complete_user_message;
  slot->len = complete_user_message ? 0 : payload_len;
  slot->data = payload;
  sctp->rx_queue_bytes += slot->len;
}

static void sctp_process_ready_data(Sctp* sctp) {
  while (1) {
    uint32_t next_tsn = sctp->remote_cumulative_tsn + 1;
    SctpRxQueuedData* queued = sctp_find_queued_tsn(sctp, next_tsn);
    if (!queued) {
      return;
    }

    if (!queued->delivered) {
      sctp_process_ordered_data_chunk(sctp, queued->sid, queued->ssn, queued->ppid,
                                      queued->flags, queued->data, queued->len);
    }
    sctp_rx_queue_clear_slot(sctp, queued);
    sctp->remote_cumulative_tsn = next_tsn;
  }
}

static void sctp_advance_cumulative_tsn(Sctp* sctp, uint32_t new_cumulative_tsn, const char* reason) {
  if (!sctp_tsn_after(new_cumulative_tsn, sctp->remote_cumulative_tsn)) {
    LOGW("SCTP ignoring %s cumulative_tsn=%lu current=%lu",
         reason, (unsigned long)new_cumulative_tsn, (unsigned long)sctp->remote_cumulative_tsn);
    return;
  }

  LOGW("SCTP advancing cumulative TSN by %s from %lu to %lu",
       reason, (unsigned long)sctp->remote_cumulative_tsn, (unsigned long)new_cumulative_tsn);

  for (int i = 0; i < SCTP_RX_QUEUE_SIZE; i++) {
    if (sctp->rx_queue[i].used &&
        !sctp_tsn_after(sctp->rx_queue[i].tsn, new_cumulative_tsn)) {
      sctp_rx_queue_clear_slot(sctp, &sctp->rx_queue[i]);
    }
  }

  sctp_rx_reassembly_reset(sctp);
  sctp->remote_cumulative_tsn = new_cumulative_tsn;
  sctp_process_ready_data(sctp);
}

static size_t sctp_build_sack(Sctp* sctp, SctpSackChunk* sack) {
  uint16_t offsets[SCTP_RX_QUEUE_SIZE];
  int offset_count = 0;

  memset(sack, 0, sizeof(SctpSackChunk) + SCTP_RX_QUEUE_SIZE * 4);

  for (int i = 0; i < SCTP_RX_QUEUE_SIZE; i++) {
    if (!sctp->rx_queue[i].used || !sctp_tsn_after(sctp->rx_queue[i].tsn, sctp->remote_cumulative_tsn)) {
      continue;
    }

    uint32_t offset = sctp->rx_queue[i].tsn - sctp->remote_cumulative_tsn;
    if (offset == 0 || offset > 0xffff) {
      continue;
    }

    int insert = offset_count;
    while (insert > 0 && offsets[insert - 1] > (uint16_t)offset) {
      offsets[insert] = offsets[insert - 1];
      insert--;
    }
    offsets[insert] = (uint16_t)offset;
    offset_count++;
  }

  uint16_t* blocks = (uint16_t*)sack->blocks;
  int gap_count = 0;
  int i = 0;
  while (i < offset_count) {
    uint16_t start = offsets[i];
    uint16_t end = start;
    i++;
    while (i < offset_count && offsets[i] == (uint16_t)(end + 1)) {
      end = offsets[i];
      i++;
    }
    blocks[gap_count * 2] = htons(start);
    blocks[gap_count * 2 + 1] = htons(end);
    gap_count++;
  }

  sack->common.type = SCTP_SACK;
  sack->common.flags = 0x00;
  sack->common.length = htons(sizeof(SctpSackChunk) + gap_count * 4);
  sack->cumulative_tsn_ack = htonl(sctp->remote_cumulative_tsn);
  uint32_t remaining_window = sctp->rx_queue_bytes < SCTP_RX_QUEUE_BYTES_MAX
                                  ? SCTP_RX_QUEUE_BYTES_MAX - sctp->rx_queue_bytes
                                  : 0;
  sack->a_rwnd = htonl(remaining_window);
  sack->number_of_gap_ack_blocks = htons(gap_count);
  sack->number_of_dup_tsns = 0;

  return sizeof(SctpHeader) + ntohs(sack->common.length);
}
#endif

static const uint32_t crc32c_table[256] = {
    0x00000000L, 0xF26B8303L, 0xE13B70F7L, 0x1350F3F4L,
    0xC79A971FL, 0x35F1141CL, 0x26A1E7E8L, 0xD4CA64EBL,
    0x8AD958CFL, 0x78B2DBCCL, 0x6BE22838L, 0x9989AB3BL,
    0x4D43CFD0L, 0xBF284CD3L, 0xAC78BF27L, 0x5E133C24L,
    0x105EC76FL, 0xE235446CL, 0xF165B798L, 0x030E349BL,
    0xD7C45070L, 0x25AFD373L, 0x36FF2087L, 0xC494A384L,
    0x9A879FA0L, 0x68EC1CA3L, 0x7BBCEF57L, 0x89D76C54L,
    0x5D1D08BFL, 0xAF768BBCL, 0xBC267848L, 0x4E4DFB4BL,
    0x20BD8EDEL, 0xD2D60DDDL, 0xC186FE29L, 0x33ED7D2AL,
    0xE72719C1L, 0x154C9AC2L, 0x061C6936L, 0xF477EA35L,
    0xAA64D611L, 0x580F5512L, 0x4B5FA6E6L, 0xB93425E5L,
    0x6DFE410EL, 0x9F95C20DL, 0x8CC531F9L, 0x7EAEB2FAL,
    0x30E349B1L, 0xC288CAB2L, 0xD1D83946L, 0x23B3BA45L,
    0xF779DEAEL, 0x05125DADL, 0x1642AE59L, 0xE4292D5AL,
    0xBA3A117EL, 0x4851927DL, 0x5B016189L, 0xA96AE28AL,
    0x7DA08661L, 0x8FCB0562L, 0x9C9BF696L, 0x6EF07595L,
    0x417B1DBCL, 0xB3109EBFL, 0xA0406D4BL, 0x522BEE48L,
    0x86E18AA3L, 0x748A09A0L, 0x67DAFA54L, 0x95B17957L,
    0xCBA24573L, 0x39C9C670L, 0x2A993584L, 0xD8F2B687L,
    0x0C38D26CL, 0xFE53516FL, 0xED03A29BL, 0x1F682198L,
    0x5125DAD3L, 0xA34E59D0L, 0xB01EAA24L, 0x42752927L,
    0x96BF4DCCL, 0x64D4CECFL, 0x77843D3BL, 0x85EFBE38L,
    0xDBFC821CL, 0x2997011FL, 0x3AC7F2EBL, 0xC8AC71E8L,
    0x1C661503L, 0xEE0D9600L, 0xFD5D65F4L, 0x0F36E6F7L,
    0x61C69362L, 0x93AD1061L, 0x80FDE395L, 0x72966096L,
    0xA65C047DL, 0x5437877EL, 0x4767748AL, 0xB50CF789L,
    0xEB1FCBADL, 0x197448AEL, 0x0A24BB5AL, 0xF84F3859L,
    0x2C855CB2L, 0xDEEEDFB1L, 0xCDBE2C45L, 0x3FD5AF46L,
    0x7198540DL, 0x83F3D70EL, 0x90A324FAL, 0x62C8A7F9L,
    0xB602C312L, 0x44694011L, 0x5739B3E5L, 0xA55230E6L,
    0xFB410CC2L, 0x092A8FC1L, 0x1A7A7C35L, 0xE811FF36L,
    0x3CDB9BDDL, 0xCEB018DEL, 0xDDE0EB2AL, 0x2F8B6829L,
    0x82F63B78L, 0x709DB87BL, 0x63CD4B8FL, 0x91A6C88CL,
    0x456CAC67L, 0xB7072F64L, 0xA457DC90L, 0x563C5F93L,
    0x082F63B7L, 0xFA44E0B4L, 0xE9141340L, 0x1B7F9043L,
    0xCFB5F4A8L, 0x3DDE77ABL, 0x2E8E845FL, 0xDCE5075CL,
    0x92A8FC17L, 0x60C37F14L, 0x73938CE0L, 0x81F80FE3L,
    0x55326B08L, 0xA759E80BL, 0xB4091BFFL, 0x466298FCL,
    0x1871A4D8L, 0xEA1A27DBL, 0xF94AD42FL, 0x0B21572CL,
    0xDFEB33C7L, 0x2D80B0C4L, 0x3ED04330L, 0xCCBBC033L,
    0xA24BB5A6L, 0x502036A5L, 0x4370C551L, 0xB11B4652L,
    0x65D122B9L, 0x97BAA1BAL, 0x84EA524EL, 0x7681D14DL,
    0x2892ED69L, 0xDAF96E6AL, 0xC9A99D9EL, 0x3BC21E9DL,
    0xEF087A76L, 0x1D63F975L, 0x0E330A81L, 0xFC588982L,
    0xB21572C9L, 0x407EF1CAL, 0x532E023EL, 0xA145813DL,
    0x758FE5D6L, 0x87E466D5L, 0x94B49521L, 0x66DF1622L,
    0x38CC2A06L, 0xCAA7A905L, 0xD9F75AF1L, 0x2B9CD9F2L,
    0xFF56BD19L, 0x0D3D3E1AL, 0x1E6DCDEEL, 0xEC064EEDL,
    0xC38D26C4L, 0x31E6A5C7L, 0x22B65633L, 0xD0DDD530L,
    0x0417B1DBL, 0xF67C32D8L, 0xE52CC12CL, 0x1747422FL,
    0x49547E0BL, 0xBB3FFD08L, 0xA86F0EFCL, 0x5A048DFFL,
    0x8ECEE914L, 0x7CA56A17L, 0x6FF599E3L, 0x9D9E1AE0L,
    0xD3D3E1ABL, 0x21B862A8L, 0x32E8915CL, 0xC083125FL,
    0x144976B4L, 0xE622F5B7L, 0xF5720643L, 0x07198540L,
    0x590AB964L, 0xAB613A67L, 0xB831C993L, 0x4A5A4A90L,
    0x9E902E7BL, 0x6CFBAD78L, 0x7FAB5E8CL, 0x8DC0DD8FL,
    0xE330A81AL, 0x115B2B19L, 0x020BD8EDL, 0xF0605BEEL,
    0x24AA3F05L, 0xD6C1BC06L, 0xC5914FF2L, 0x37FACCF1L,
    0x69E9F0D5L, 0x9B8273D6L, 0x88D28022L, 0x7AB90321L,
    0xAE7367CAL, 0x5C18E4C9L, 0x4F48173DL, 0xBD23943EL,
    0xF36E6F75L, 0x0105EC76L, 0x12551F82L, 0xE03E9C81L,
    0x34F4F86AL, 0xC69F7B69L, 0xD5CF889DL, 0x27A40B9EL,
    0x79B737BAL, 0x8BDCB4B9L, 0x988C474DL, 0x6AE7C44EL,
    0xBE2DA0A5L, 0x4C4623A6L, 0x5F16D052L, 0xAD7D5351L};

uint32_t crc32c(uint32_t crc, const uint8_t* data, unsigned int length) {
  while (length--) {
    crc = crc32c_table[(crc ^ *data++) & 0xFFL] ^ (crc >> 8);
  }
  return crc ^ 0xffffffff;
}

static uint32_t sctp_get_checksum(Sctp* sctp, const uint8_t* buf, size_t len) {
  uint32_t crc = crc32c(0xffffffff, buf, len);
  return crc;
}

static int sctp_outgoing_data_cb(void* userdata, void* buf, size_t len, uint8_t tos, uint8_t set_df) {
  Sctp* sctp = (Sctp*)userdata;

#if !CONFIG_USE_USRSCTP
  sctp_tx_packet_count++;
#if LIBPEER_PACKET_TRACE
  if (sctp_tx_packet_count <= 24) {
    LOGI("SCTP tx packet #%u len=%u connected=%d", sctp_tx_packet_count, (unsigned)len, sctp->connected);
    sctp_log_bytes("SCTP tx packet", (const uint8_t*)buf, len);
  }
#endif
#endif

  dtls_srtp_write(sctp->dtls_srtp, buf, len);
  return 0;
}

int sctp_outgoing_data(Sctp* sctp, char* buf, size_t len, SctpDataPpid ppid, uint16_t sid) {
#if CONFIG_USE_USRSCTP
  int res;
  struct sctp_sendv_spa spa = {0};

  spa.sendv_flags = SCTP_SEND_SNDINFO_VALID;

  spa.sendv_sndinfo.snd_sid = sid;
  spa.sendv_sndinfo.snd_flags = SCTP_EOR;
  spa.sendv_sndinfo.snd_ppid = htonl(ppid);

  res = usrsctp_sendv(sctp->sock, buf, len, NULL, 0, &spa, sizeof(spa), SCTP_SENDV_SPA, 0);
  if (res < 0) {
    LOGE("sctp sendv error %d: %s", errno, strerror(errno));
  }
  return res;
#else
  size_t padding_len = 0;
  size_t payload_max = SCTP_MTU - sizeof(SctpPacket) - sizeof(SctpDataChunk);
  size_t pos = 0;
  static uint16_t sqn = 0;

  SctpPacket* packet = (SctpPacket*)(sctp->buf);
  SctpDataChunk* chunk = (SctpDataChunk*)(packet->chunks);
  uint8_t chunk_flags = 0x02;

  sctp_tx_user_message_count++;
#if LIBPEER_PACKET_TRACE
  if (sctp_tx_user_message_count <= 12) {
    LOGI("SCTP tx user message #%u sid=%u ppid=%u(%s) len=%u payload_max=%u connected=%d tsn=%lu",
         sctp_tx_user_message_count, sid, ppid, sctp_ppid_name(ppid), (unsigned)len,
         (unsigned)payload_max, sctp->connected, (unsigned long)sctp->tsn);
    sctp_log_bytes("SCTP tx user message", (const uint8_t*)buf, len);
  }
#endif

  packet->header.source_port = htons(sctp->local_port);
  packet->header.destination_port = htons(sctp->remote_port);
  packet->header.verification_tag = sctp->verification_tag;

  chunk->type = SCTP_DATA;
  chunk->sid = htons(sid);
  chunk->sqn = htons(sqn++);
  chunk->ppid = htonl(ppid);

  while (len > payload_max) {
    chunk->iube = chunk_flags;
    chunk->length = htons(payload_max + sizeof(SctpDataChunk));
    chunk->tsn = htonl(sctp->tsn++);
    memcpy(chunk->data, buf + pos, payload_max);
    packet->header.checksum = 0;

    packet->header.checksum = sctp_get_checksum(sctp, (const uint8_t*)sctp->buf, SCTP_MTU);

    sctp_outgoing_data_cb(sctp, sctp->buf, SCTP_MTU, 0, 0);
    chunk_flags = 0x00;
    len -= payload_max;
    pos += payload_max;
  }

  if (len > 0) {
    chunk->iube = chunk_flags | 0x01;
    chunk->length = htons(len + sizeof(SctpDataChunk));
    chunk->tsn = htonl(sctp->tsn++);
    memset(chunk->data, 0, payload_max);
    memcpy(chunk->data, buf + pos, len);
    packet->header.checksum = 0;

    padding_len = 4 * ((len + sizeof(SctpDataChunk) + sizeof(SctpPacket) + 3) / 4);

    packet->header.checksum = sctp_get_checksum(sctp, (const uint8_t*)sctp->buf, padding_len);

    sctp_outgoing_data_cb(sctp, sctp->buf, padding_len, 0, 0);
  }
#endif
  return len;
}

void sctp_add_stream_mapping(Sctp* sctp, const char* label, uint16_t sid) {
  if (sctp->stream_count < SCTP_MAX_STREAMS) {
    strncpy(sctp->stream_table[sctp->stream_count].label, label, sizeof(sctp->stream_table[sctp->stream_count].label));
    sctp->stream_table[sctp->stream_count].sid = sid;
    sctp->stream_count++;
  } else
    LOGE("Stream table full. Cannot add more streams.");
}

void sctp_parse_data_channel_open(Sctp* sctp, uint16_t sid, char* data, size_t length) {
  if (length < 12)
    return;  // Not enough data for a DATA_CHANNEL_OPEN message

  if (data[0] == DATA_CHANNEL_OPEN) {
    uint16_t label_length = ntohs(*(uint16_t*)(data + 8));
    uint16_t protocol_length = ntohs(*(uint16_t*)(data + 10));

    // Ensure we have enough data for the label and protocol
    if (length < 12 + label_length + protocol_length)
      return;

    char* label = (char*)(data + 12);

    // copy and null-terminate
    char label_str[label_length + 1];
    memcpy(label_str, label, label_length);
    label_str[label_length] = '\0';

#if LIBPEER_PACKET_TRACE
    LOGI("DATA_CHANNEL_OPEN label=%s sid=%d", label_str, sid);
#endif

    // Add stream mapping
    sctp_add_stream_mapping(sctp, label_str, sid);
    char ack = DATA_CHANNEL_ACK;
    sctp_outgoing_data(sctp, &ack, 1, DATA_CHANNEL_PPID_CONTROL, sid);
  }
}

void sctp_handle_sctp_packet(Sctp* sctp, char* buf, size_t len) {
  if (len <= 29)
    return;

  if (buf[12] != 0)  // if chunk_type is no zero, it's not data
    return;

  uint16_t sid = ntohs(*(uint16_t*)(buf + 20));
  uint32_t ppid = ntohl(*(uint32_t*)(buf + 24));

  if (ppid == DATA_CHANNEL_PPID_CONTROL)
    sctp_parse_data_channel_open(sctp, sid, buf + 28, len - 28);
}

void sctp_incoming_data(Sctp* sctp, char* buf, size_t len) {
  if (!sctp)
    return;

#if CONFIG_USE_USRSCTP
  sctp_handle_sctp_packet(sctp, buf, len);
  usrsctp_conninput(sctp, buf, len, 0);
#else
  size_t length = 0;
  size_t pos = sizeof(SctpHeader);
  SctpChunkCommon* chunk_common;
  SctpPacket* in_packet = (SctpPacket*)buf;
  SctpPacket* out_packet = (SctpPacket*)sctp->buf;

  // Header
#if 0
  LOGD("source_port %d", ntohs(in_packet->header.source_port));
  LOGD("destination_port %d", ntohs(in_packet->header.destination_port));
  LOGD("verification_tag %ld", ntohl(in_packet->header.verification_tag));
  LOGD("checksum %d", ntohs(in_packet->header.checksum));
#endif
  uint32_t crc32c = in_packet->header.checksum;

  in_packet->header.checksum = 0;

  if (crc32c != sctp_get_checksum(sctp, (const uint8_t*)buf, len)) {
    LOGE("checksum error");
    sctp_log_bytes("SCTP checksum error packet", (const uint8_t*)buf, len);
    return;
  }

  sctp_rx_packet_count++;
#if LIBPEER_PACKET_TRACE
  if (sctp_rx_packet_count <= 16) {
    LOGI("SCTP rx packet #%u len=%u source=%u dest=%u vtag=0x%08lx connected=%d",
         sctp_rx_packet_count, (unsigned)len, ntohs(in_packet->header.source_port),
         ntohs(in_packet->header.destination_port),
         (unsigned long)ntohl(in_packet->header.verification_tag), sctp->connected);
    sctp_log_bytes("SCTP rx packet", (const uint8_t*)buf, len);
  }
#endif

  // prepare outgoing packet
  memset(sctp->buf, 0, sizeof(sctp->buf));
  while ((4 * (pos + 3) / 4) < len) {
    length = 0;
    chunk_common = (SctpChunkCommon*)(buf + pos);
    uint16_t chunk_length = ntohs(chunk_common->length);
    if (chunk_length < sizeof(SctpChunkCommon) || pos + chunk_length > len) {
      LOGE("Invalid SCTP chunk length %u", chunk_length);
      break;
    }

    sctp_rx_chunk_count++;
#if LIBPEER_PACKET_TRACE
    if (sctp_rx_chunk_count <= 32 ||
        chunk_common->type == SCTP_HEARTBEAT ||
        chunk_common->type == SCTP_HEARTBEAT_ACK ||
        chunk_common->type == SCTP_ABORT ||
        chunk_common->type == SCTP_ERROR ||
        chunk_common->type == SCTP_AUTH ||
        chunk_common->type == SCTP_FORWARD_TSN ||
        chunk_common->type == SCTP_SHUTDOWN ||
        chunk_common->type == SCTP_SHUTDOWN_ACK ||
        chunk_common->type == SCTP_SHUTDOWN_COMPLETE) {
      LOGI("SCTP rx chunk #%u type=%u(%s) flags=0x%02x chunk_len=%u packet_len=%u pos=%u connected=%d",
           sctp_rx_chunk_count, chunk_common->type, sctp_chunk_type_name(chunk_common->type),
           chunk_common->flags, chunk_length, (unsigned)len, (unsigned)pos, sctp->connected);
    }
#endif

    int notify_open = 0;
    switch (chunk_common->type) {
      case SCTP_DATA: {
        SctpDataChunk* data_chunk = (SctpDataChunk*)(buf + pos);
        SctpSackChunk* sack_chunk = (SctpSackChunk*)out_packet->chunks;
#if LIBPEER_PACKET_TRACE
        uint32_t ppid = ntohl(data_chunk->ppid);
        uint16_t data_len = ntohs(data_chunk->length);
        uint16_t sid = ntohs(data_chunk->sid);
        uint8_t first_data_byte = data_len > sizeof(SctpDataChunk) ? data_chunk->data[0] : 0;
#endif

        sctp_rx_data_count++;
#if LIBPEER_PACKET_TRACE
        if (sctp_rx_data_count <= 24) {
          LOGI("SCTP rx DATA #%u tsn=%lu sid=%u ssn=%u flags=0x%02x ppid=%lu(%s) data_len=%u first=0x%02x",
               sctp_rx_data_count, (unsigned long)ntohl(data_chunk->tsn), sid,
               ntohs(data_chunk->sqn), data_chunk->iube, (unsigned long)ppid,
               sctp_ppid_name(ppid), data_len, first_data_byte);
        }

        LOGD("SCTP_DATA. ppid = %ld, data = %.2x", ppid, first_data_byte);
#endif
        sctp_queue_data_chunk(sctp, data_chunk);
        sctp_process_ready_data(sctp);
        length = sctp_build_sack(sctp, sack_chunk);
      } break;
      case SCTP_INIT: {
        LOGD("SCTP_INIT");

        SctpInitChunk* init_chunk;
        init_chunk = (SctpInitChunk*)in_packet->chunks;
        sctp->verification_tag = init_chunk->initiate_tag;
        sctp_set_remote_initial_tsn(sctp, ntohl(init_chunk->initial_tsn));

        SctpInitChunk* init_ack = (SctpInitChunk*)out_packet->chunks;
        init_ack->common.type = SCTP_INIT_ACK;
        init_ack->common.flags = 0x00;
        init_ack->common.length = htons(20 + 8);
        init_ack->initiate_tag = htonl(0x12345678);
        init_ack->a_rwnd = htonl(0x100000);
        init_ack->number_of_outbound_streams = 0xffff;
        init_ack->number_of_inbound_streams = 0xffff;
        init_ack->initial_tsn = htonl(sctp->tsn);

        SctpChunkParam* param = init_ack->param;

        param->type = htons(SCTP_PARAM_STATE_COOKIE);
        param->length = htons(8);
        *(uint32_t*)&param->value = htonl(0x02);
        length = ntohs(init_ack->common.length) + sizeof(SctpHeader);

        sctp_mark_connected(sctp, "INIT");
      } break;
      case SCTP_INIT_ACK: {
        SctpInitChunk* init_ack = (SctpInitChunk*)in_packet->chunks;
        SctpCookieEchoChunk* cookie_echo = (SctpCookieEchoChunk*)out_packet->chunks;
        SctpChunkParam* param = NULL;
        uint16_t init_ack_len = ntohs(init_ack->common.length);
        sctp->verification_tag = init_ack->initiate_tag;
        sctp_set_remote_initial_tsn(sctp, ntohl(init_ack->initial_tsn));
        // find cookie
        uint8_t* cookie = NULL;
        cookie = (uint8_t*)&init_ack->param[0];
        for (size_t i = 0; 20 + i + sizeof(SctpChunkParam) <= init_ack_len;) {
          int type = ntohs(*(uint16_t*)&cookie[i]);
          uint16_t param_len = ntohs(*(uint16_t*)&cookie[i + 2]);
          if (param_len < sizeof(SctpChunkParam) || 20 + i + param_len > init_ack_len) {
            break;
          }
          // find cookie param
          if (type == 0x07) {
            param = (SctpChunkParam*)&cookie[i];
            break;
          }
          i += ALIGN32(param_len);
        }

        if (!param) {
          LOGE("SCTP INIT_ACK did not include a state cookie");
          length = 0;
          break;
        }

        cookie_echo->common.type = SCTP_COOKIE_ECHO;
        cookie_echo->common.flags = 0x00;
        // cookie echo: type + flag + length (4 bytes) + cookie
        cookie_echo->common.length = htons(ntohs(param->length));
        // param: type + length (4 bytes) + cookie
        memcpy(cookie_echo->cookie, param->value, ntohs(param->length) - 4);
        length = ntohs(cookie_echo->common.length) + sizeof(SctpHeader);

        sctp_mark_connected(sctp, "INIT_ACK");
        notify_open = sctp_should_notify_open(sctp);
      } break;
      case SCTP_SACK:
#if 0
        LOGD("SCTP_SACK");
        sack = (SctpSackChunk*)in_packet->chunks;
        LOGD("cumulative_tsn_ack %d", ntohl(sack->cumulative_tsn_ack));
        LOGD("a_rwnd %d", ntohl(sack->a_rwnd));
        LOGD("number_of_gap_ack_blocks %d", sack->number_of_gap_ack_blocks);
        LOGD("number_of_dup_tsns %d", sack->number_of_dup_tsns);
#endif
// XXX: unordered sequence
#if 0
        if (sack->number_of_gap_ack_blocks > 0) {

          int blocks = ntohs(sack->number_of_gap_ack_blocks);
          LOGW("cumulative_tsn_ack: %ld, number_of_gap_ack_blocks: %d",
           ntohl(sack->cumulative_tsn_ack), blocks);

          for (int i = 0; i < blocks; i++) {

            uint16_t *start = (uint16_t*)sack->blocks + i*2;
            uint16_t *end = (uint16_t*)sack->blocks + i*2 + 1;
            LOGW("start: %d, end: %d", ntohs(*start), ntohs(*end));
            sctp->tsn = ntohl(sack->cumulative_tsn_ack) + 1;// + (*start) - 1;
          }
        } else if (sack->number_of_dup_tsns > 0) {

          LOGW("cumulative_tsn_ack: %ld, number_of_dup_tsns: %d",
           ntohl(sack->cumulative_tsn_ack),
           ntohs(sack->number_of_dup_tsns));
        }
#endif
        break;
      case SCTP_COOKIE_ECHO: {
        LOGD("SCTP_COOKIE_ECHO");
        SctpChunkCommon* common = (SctpChunkCommon*)out_packet->chunks;
        common->type = SCTP_COOKIE_ACK;
        common->length = htons(4);
        length = ntohs(common->length) + sizeof(SctpHeader);
        sctp_mark_connected(sctp, "COOKIE_ECHO");
        notify_open = sctp_should_notify_open(sctp);
        pos = len;  // Do not handle other msg
      } break;
      case SCTP_COOKIE_ACK: {
        sctp_mark_connected(sctp, "COOKIE_ACK");
        notify_open = sctp_should_notify_open(sctp);
        break;
      }
      case SCTP_HEARTBEAT: {
#if LIBPEER_PACKET_TRACE
        LOGI("SCTP_HEARTBEAT received; replying with HEARTBEAT_ACK");
#endif
        memcpy(out_packet->chunks, chunk_common, chunk_length);
        SctpChunkCommon* heartbeat_ack = (SctpChunkCommon*)out_packet->chunks;
        heartbeat_ack->type = SCTP_HEARTBEAT_ACK;
        heartbeat_ack->flags = 0x00;
        length = chunk_length + sizeof(SctpHeader);
      } break;
      case SCTP_HEARTBEAT_ACK:
#if LIBPEER_PACKET_TRACE
        LOGI("SCTP_HEARTBEAT_ACK received");
#endif
        break;
      case SCTP_FORWARD_TSN: {
        SctpSackChunk* sack_chunk = (SctpSackChunk*)out_packet->chunks;
        if (chunk_length < sizeof(SctpChunkCommon) + sizeof(uint32_t)) {
          LOGE("SCTP_FORWARD_TSN too short chunk_len=%u", chunk_length);
          break;
        }

        SctpForwardTsnChunk* forward_tsn = (SctpForwardTsnChunk*)chunk_common;
        uint32_t new_cumulative_tsn = ntohl(forward_tsn->new_cumulative_tsn);
        unsigned skipped_streams = (chunk_length - sizeof(SctpChunkCommon) - sizeof(uint32_t)) / 4;

        LOGW("SCTP_FORWARD_TSN received new_cumulative_tsn=%lu current=%lu skipped_streams=%u",
             (unsigned long)new_cumulative_tsn,
             (unsigned long)sctp->remote_cumulative_tsn,
             skipped_streams);
        sctp_advance_cumulative_tsn(sctp, new_cumulative_tsn, "FORWARD_TSN");
        length = sctp_build_sack(sctp, sack_chunk);
      } break;
      case SCTP_AUTH:
#if LIBPEER_PACKET_TRACE
        LOGI("SCTP_AUTH chunk received len=%u; authentication is not validated in minimal SCTP backend",
             chunk_length);
#endif
        break;
      case SCTP_ABORT:
        LOGE("SCTP_ABORT received flags=0x%02x chunk_len=%u packet_len=%u connected=%d",
             chunk_common->flags, chunk_length, (unsigned)len, sctp->connected);
        sctp_log_bytes("SCTP_ABORT chunk", (const uint8_t*)chunk_common, chunk_length);
        sctp_log_abort_causes(chunk_common);
        sctp->connected = 0;
        if (sctp->onclose) {
          sctp->onclose(sctp->userdata);
        }
        break;
      case SCTP_ERROR:
        LOGE("SCTP_ERROR received flags=0x%02x chunk_len=%u", chunk_common->flags, chunk_length);
        sctp_log_bytes("SCTP_ERROR chunk", (const uint8_t*)chunk_common, chunk_length);
        break;
      case SCTP_SHUTDOWN:
      case SCTP_SHUTDOWN_ACK:
      case SCTP_SHUTDOWN_COMPLETE:
        LOGW("SCTP shutdown chunk received type=%u(%s) chunk_len=%u",
             chunk_common->type, sctp_chunk_type_name(chunk_common->type), chunk_length);
        break;
      default:
        LOGW("Unknown chunk type %d", chunk_common->type);
        sctp_log_bytes("Unknown SCTP chunk", (const uint8_t*)chunk_common, chunk_length);
        length = 0;
        break;
    }

    out_packet->header.source_port = htons(sctp->local_port);
    out_packet->header.destination_port = htons(sctp->remote_port);
    out_packet->header.verification_tag = sctp->verification_tag;
    out_packet->header.checksum = 0x00;

    if (length > 0) {
      // padding 4
      length = (4 * ((length + 3) / 4));
      out_packet->header.checksum = sctp_get_checksum(sctp, sctp->buf, length);
#if LIBPEER_PACKET_TRACE
      if (sctp_rx_chunk_count <= 32 ||
          chunk_common->type == SCTP_HEARTBEAT ||
          chunk_common->type == SCTP_FORWARD_TSN ||
          chunk_common->type == SCTP_INIT ||
          chunk_common->type == SCTP_INIT_ACK ||
          chunk_common->type == SCTP_COOKIE_ECHO) {
        LOGI("SCTP tx response to %s len=%u vtag=0x%08lx",
             sctp_chunk_type_name(chunk_common->type), (unsigned)length,
             (unsigned long)ntohl(out_packet->header.verification_tag));
        sctp_log_bytes("SCTP tx response", (const uint8_t*)sctp->buf, length);
      }
#endif
      dtls_srtp_write(sctp->dtls_srtp, sctp->buf, length);
      // sctp_outgoing_data_cb(sctp, sctp->buf, SCTP_MTU, 0, 0);
    }
    if (notify_open && sctp->onopen) {
      sctp->onopen(sctp->userdata);
    }
    pos += 4 * ((chunk_length + 3) / 4);
  }
#endif
}

#if CONFIG_USE_USRSCTP
static int sctp_handle_incoming_data(Sctp* sctp, char* data, size_t len, uint32_t ppid, uint16_t sid, int flags) {
  switch (ppid) {
    case DATA_CHANNEL_PPID_CONTROL:
      break;

    case DATA_CHANNEL_PPID_DOMSTRING:
    case DATA_CHANNEL_PPID_BINARY:
    case DATA_CHANNEL_PPID_DOMSTRING_PARTIAL:
    case DATA_CHANNEL_PPID_BINARY_PARTIAL:

      LOGD("Got message (size = %ld)", len);
      if (sctp->onmessage) {
        sctp->onmessage(data, len, sctp->userdata, sid);
      }
      break;

    default:
      break;
  }
  return 0;
}

static void sctp_process_notification(Sctp* sctp, union sctp_notification* notification, size_t len) {
  if (notification->sn_header.sn_length != (uint32_t)len) {
    return;
  }

  switch (notification->sn_header.sn_type) {
    case SCTP_ASSOC_CHANGE:

      switch (notification->sn_assoc_change.sac_state) {
        case SCTP_COMM_UP:

          sctp->connected = 1;
          if (sctp->onopen) {
            sctp->onopen(sctp->userdata);
          }

          break;

        case SCTP_COMM_LOST:
        case SCTP_SHUTDOWN_COMP:
          sctp->connected = 0;
          if (sctp->onclose) {
            sctp->onclose(sctp->userdata);
          }
        default:
          break;
      }
      break;
    default:
      break;
  }
}

static int sctp_incoming_data_cb(struct socket* sock, union sctp_sockstore addr, void* data, size_t len, struct sctp_rcvinfo recv_info, int flags, void* userdata) {
  Sctp* sctp = (Sctp*)userdata;
  LOGD("Data of length %u received on stream %u with SSN %u, TSN %u, PPID %u",
       (uint32_t)len,
       recv_info.rcv_sid,
       recv_info.rcv_ssn,
       recv_info.rcv_tsn,
       ntohl(recv_info.rcv_ppid));
  if (flags & MSG_NOTIFICATION) {
    sctp_process_notification(sctp, (union sctp_notification*)data, len);
  } else {
    sctp_handle_incoming_data(sctp, data, len, ntohl(recv_info.rcv_ppid), recv_info.rcv_sid, flags);
  }
  free(data);  // we need to free the memory that usrsctp allocates
  return 0;
}
#endif

int sctp_create_association(Sctp* sctp, DtlsSrtp* dtls_srtp) {
  sctp->dtls_srtp = dtls_srtp;
  sctp->local_port = 5000;
  sctp->remote_port = 5000;
  sctp->tsn = 1234;
#if !CONFIG_USE_USRSCTP
  sctp_rx_packet_count = 0;
  sctp_rx_chunk_count = 0;
  sctp_rx_data_count = 0;
  sctp_tx_packet_count = 0;
  sctp_tx_user_message_count = 0;
  sctp->open_notified = 0;
  sctp->remote_tsn_initialized = 0;
  sctp->remote_cumulative_tsn = 0;
  sctp_rx_queue_reset(sctp);
  sctp_rx_reassembly_reset(sctp);
  LOGI("SCTP association starting local_port=%d remote_port=%d initial_tsn=%lu sctp_mtu=%d config_mtu=%d",
       sctp->local_port, sctp->remote_port, (unsigned long)sctp->tsn, SCTP_MTU, CONFIG_MTU);
#endif
#if CONFIG_USE_USRSCTP
  int ret = -1;
  usrsctp_init(0, sctp_outgoing_data_cb, NULL);
  usrsctp_sysctl_set_sctp_ecn_enable(0);
  usrsctp_register_address(sctp);

  struct socket* sock = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP,
                                       sctp_incoming_data_cb, NULL, 0, sctp);

  if (!sock) {
    LOGE("usrsctp_socket failed");
    return -1;
  }

  do {
    if (usrsctp_set_non_blocking(sock, 1) < 0) {
      LOGE("usrsctp_set_non_blocking failed");
      break;
    }

    struct linger lopt;
    lopt.l_onoff = 1;
    lopt.l_linger = 0;
    usrsctp_setsockopt(sock, SOL_SOCKET, SO_LINGER, &lopt, sizeof(lopt));

#if 0
    struct sctp_paddrparams peer_param;
    memset(&peer_param, 0, sizeof peer_param);
    peer_param.spp_flags = SPP_PMTUD_DISABLE;
    peer_param.spp_pathmtu = 1200;
    usrsctp_setsockopt(s, IPPROTO_SCTP, SCTP_PEER_ADDR_PARAMS, &peer_param, sizeof peer_param);
#endif

    struct sctp_assoc_value av;
    av.assoc_id = SCTP_ALL_ASSOC;
    av.assoc_value = SCTP_ENABLE_RESET_STREAM_REQ | SCTP_ENABLE_CHANGE_ASSOC_REQ;
    usrsctp_setsockopt(sock, IPPROTO_SCTP, SCTP_ENABLE_STREAM_RESET, &av, sizeof(av));

    uint32_t nodelay = 1;
    usrsctp_setsockopt(sock, IPPROTO_SCTP, SCTP_NODELAY, &nodelay, sizeof(nodelay));

    static uint16_t event_types[] = {
        SCTP_ASSOC_CHANGE,
        SCTP_PEER_ADDR_CHANGE,
        SCTP_REMOTE_ERROR,
        SCTP_SHUTDOWN_EVENT,
        SCTP_ADAPTATION_INDICATION,
        SCTP_SEND_FAILED_EVENT,
        SCTP_SENDER_DRY_EVENT,
        SCTP_STREAM_RESET_EVENT,
        SCTP_STREAM_CHANGE_EVENT};

    struct sctp_event event;
    memset(&event, 0, sizeof(event));
    event.se_assoc_id = SCTP_ALL_ASSOC;
    event.se_on = 1;
    for (int i = 0; i < sizeof(event_types) / sizeof(uint16_t); i++) {
      event.se_type = event_types[i];
      usrsctp_setsockopt(sock, IPPROTO_SCTP, SCTP_EVENT, &event, sizeof(event));
    }

    struct sctp_initmsg init_msg;
    memset(&init_msg, 0, sizeof init_msg);
    init_msg.sinit_num_ostreams = 300;
    init_msg.sinit_max_instreams = 300;
    usrsctp_setsockopt(sock, IPPROTO_SCTP, SCTP_INITMSG, &init_msg, sizeof init_msg);

    struct sockaddr_conn sconn;
    memset(&sconn, 0, sizeof(sconn));
    sconn.sconn_family = AF_CONN;
    sconn.sconn_port = htons(sctp->local_port);
    sconn.sconn_addr = (void*)sctp;
    ret = usrsctp_bind(sock, (struct sockaddr*)&sconn, sizeof(sconn));

    struct sockaddr_conn rconn;

    memset(&rconn, 0, sizeof(struct sockaddr_conn));
    rconn.sconn_family = AF_CONN;
    rconn.sconn_port = htons(sctp->remote_port);
    rconn.sconn_addr = (void*)sctp;
    ret = usrsctp_connect(sock, (struct sockaddr*)&rconn, sizeof(struct sockaddr_conn));

    if (ret < 0 && errno != EINPROGRESS) {
      LOGE("connect error");
      break;
    }

    ret = 0;

  } while (0);

  if (ret < 0) {
    sctp_destroy_association(sctp);
    return -1;
  }

  sctp->sock = sock;
#else
  // send SCTP_INIT
  int length = 0;
  SctpInitChunk* init_chunk;
  SctpHeader* header;
  SctpPacket* out_packet = (SctpPacket*)sctp->buf;
  header = &out_packet->header;
  init_chunk = (SctpInitChunk*)out_packet->chunks;

  header->source_port = htons(sctp->local_port);
  header->destination_port = htons(sctp->remote_port);
  header->verification_tag = 0x0;
  init_chunk->common.type = SCTP_INIT;
  init_chunk->common.flags = 0x00;
  init_chunk->common.length = htons(20);
  init_chunk->initiate_tag = htonl(0x12345678);
  init_chunk->a_rwnd = htonl(0x100000);
  init_chunk->number_of_outbound_streams = 0xffff;
  init_chunk->number_of_inbound_streams = 0xffff;
  init_chunk->initial_tsn = htonl(sctp->tsn);
  length = ntohs(init_chunk->common.length) + sizeof(SctpHeader);
  length = (4 * ((length + 3) / 4));
  header->checksum = sctp_get_checksum(sctp, sctp->buf, length);
  dtls_srtp_write(sctp->dtls_srtp, sctp->buf, length);
#endif

  return 0;
}

void sctp_destroy_association(Sctp* sctp) {
#if !CONFIG_USE_USRSCTP
  if (sctp) {
    sctp_rx_queue_reset(sctp);
    sctp_rx_reassembly_reset(sctp);
  }
#endif
#if CONFIG_USE_USRSCTP
  if (sctp && sctp->sock) {
    usrsctp_shutdown(sctp->sock, SHUT_RDWR);
    usrsctp_close(sctp->sock);
    usrsctp_finish();
    sctp->sock = NULL;
  }
#endif
}

int sctp_is_connected(Sctp* sctp) {
  return sctp->connected;
}

void sctp_onmessage(Sctp* sctp, void (*onmessage)(char* msg, size_t len, void* userdata, uint16_t sid)) {
  sctp->onmessage = onmessage;
}

void sctp_onopen(Sctp* sctp, void (*onopen)(void* userdata)) {
  sctp->onopen = onopen;
}

void sctp_onclose(Sctp* sctp, void (*onclose)(void* userdata)) {
  sctp->onclose = onclose;
}
