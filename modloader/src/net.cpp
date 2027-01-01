#include "net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <math.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <deque>

#include "log.h"
#include "world.h"
#include "connection_check.h"
#include "menu_lobby.h"
#if defined(SNMOD_BASE_GEOMETRY_CAPTURE)
#include "base_geometry_reliable.h"
#endif

void net_note_session_role(bool is_host, uint32_t host_id);

void net_world_autoload_notify(const char* slot, uint32_t generation);
void net_world_autoload_cancel();
bool session_world_servable(const char* slot);

namespace {

constexpr uint32_t kMagic = 0x534E4D31;

constexpr size_t kWorldNoticeCapacity = 8;
pthread_mutex_t g_world_notice_lock = PTHREAD_MUTEX_INITIALIZER;
WorldNotice g_world_notices[kWorldNoticeCapacity];
size_t g_world_notice_head = 0;
size_t g_world_notice_count = 0;

void push_world_notice(WorldNotice notice) {
    pthread_mutex_lock(&g_world_notice_lock);
    if (g_world_notice_count == kWorldNoticeCapacity) {
        g_world_notice_head = (g_world_notice_head + 1) % kWorldNoticeCapacity;
        --g_world_notice_count;
    }
    g_world_notices[(g_world_notice_head + g_world_notice_count) % kWorldNoticeCapacity] = notice;
    ++g_world_notice_count;
    pthread_mutex_unlock(&g_world_notice_lock);
}

void rebuild_offer_from_disk();

void adopt_received_world_identity(uint32_t generation);

enum PacketType : uint8_t {
    kPacketHello = 1,
    kPacketState = 2,
    kPacketWorldRequest = 3,
    kPacketWorldManifest = 4,
    kPacketWorldChunk = 5,
    kPacketWorldAck = 6,
    kPacketWorldComplete = 7,
    kPacketWorldRefuse = 8,
    kPacketWorldEvent = 9,
    kPacketWorldEventAck = 10,
    kPacketTime = 11,
    kPacketVehicle = 12,
    kPacketSessionPresence = 13,
    kPacketJoinRequest = 14,
    kPacketJoinReply = 15,
    kPacketSessionLeave = 16,
    kPacketWorldEventStatus = 19,
#if defined(SNMOD_BASE_GEOMETRY_CAPTURE)
    kPacketGeometryFragment = 17,
    kPacketGeometryAck = 18,
    kPacketCreatureProbe = 20,
#endif
};

constexpr uint32_t kSessionFlagIsHost = 1u << 0;
constexpr uint32_t kSessionFlagHasWorld = 1u << 1;
constexpr uint32_t kSessionFlagMember = 1u << 2;
constexpr double kElectionConvergenceSeconds = 2.0;
constexpr double kJoinRetrySeconds = 1.0;
constexpr size_t kGameBuildCapacity = 32;
constexpr size_t kModVersionCapacity = 41;
constexpr char kGameBuild[] = "1.22.83811";
#ifndef MOD_VERSION
#define MOD_VERSION "unknown"
#endif
constexpr char kModVersion[] = MOD_VERSION;

constexpr double kWorldChunkTimeout = 0.35;
constexpr double kWorldRequestInterval = 2.0;
constexpr double kWorldRequestRetryInterval = 10.0;
constexpr double kGuestIdleSeconds = 30.0;
constexpr int kWorldMaxGuests = 2;
constexpr size_t kWorldOfferLimit = kWorldMaxTransferBytes;

constexpr double kTimePacketInterval = 1.0;

constexpr size_t kMaxVehicles = 8;
constexpr double kVehicleTimeout = 5.0;

#pragma pack(push, 1)
struct PacketHeader {
    uint32_t magic;
    uint8_t type;
    uint8_t reserved[3];
};

constexpr uint32_t kHelloIsHost = 1u << 0;

struct HelloPacket {
    PacketHeader header;
    uint32_t id;
    uint32_t flags;
};

struct StatePacket {
    PacketHeader header;
    uint32_t id;
    uint32_t sequence;
    float x;
    float y;
    float z;
    float yaw;
    float pitch;
    float view_yaw;
    uint32_t flags;
    float anim_floats[kNetAnimFloats];
    uint8_t anim_underwater;
    uint8_t anim_cinematics;
    uint8_t anim_float_count;
    uint32_t held_tech;
    uint32_t suit_tech;
    uint32_t fins_tech;
    uint32_t head_tech;
    uint8_t environment_id[16];
    HeldRotation held_rotation;
    uint8_t held_rotation_valid;
    HeldOffset held_offset;
};

struct VehiclePacket {
    PacketHeader header;
    uint32_t id;
    uint32_t sequence;
    uint8_t guid[16];
    char classId[16];
    char object_id[kVehicleObjectIdSize];
    float x, y, z;
    float yaw, pitch, roll;
};

struct WorldRequestPacket {
    PacketHeader header;
    uint32_t id;
};

struct WorldManifestPacket {
    PacketHeader header;
    uint32_t id;
    char slot[24];
    uint8_t file_count;
    uint8_t reserved[3];
    struct {
        char name[32];
        uint32_t size;
        uint32_t checksum;
    } files[kWorldFileCount];
    uint32_t generation;
};

struct WorldChunkPacket {
    PacketHeader header;
    uint32_t id;
    uint8_t file_index;
    uint8_t reserved8;
    uint16_t reserved16;
    uint32_t offset;
    uint16_t payload_size;
    uint16_t reserved16b;
    uint8_t payload[kWorldChunkPayload];
};

constexpr uint32_t kWorldChunkWindow = 4;

uint32_t g_receive_generation = 0;
uint32_t g_connection_progress_generation = 0;
uint32_t g_connection_progress_host = 0;
uint32_t g_connection_received_chunks = 0;

struct WorldAckPacket {
    PacketHeader header;
    uint32_t id;
    uint8_t file_index;
    uint8_t reserved8;
    uint16_t reserved16;
    uint32_t received;
};

struct WorldCompletePacket {
    PacketHeader header;
    uint32_t id;
    uint8_t ok;
    uint8_t reserved[3];
};

struct EventStreamStamp {
    uint8_t session_id[16];
    uint32_t epoch;
    uint32_t stream_id;
    uint32_t first_sequence;
};

struct WorldEventPacket {
    PacketHeader header;
    uint32_t id;
    uint32_t origin_id;
    uint32_t sequence;
    uint8_t kind;
    uint8_t build_flags;
    uint16_t reserved16;
    uint8_t guid[16];
    uint8_t class_id[16];
    int32_t tech_type;
    float constructed_amount;
    float x;
    float y;
    float z;
    float qx;
    float qy;
    float qz;
    float qw;
    float vx;
    float vy;
    float vz;
    char object_id[kWorldEventObjectIdSize];
    int32_t proto_version;
    int32_t face_linked_module_type;
    float face_linked_position[3];
    int32_t face_cell[3];
    uint32_t face_direction;
    uint8_t face_has_value;
    uint8_t reserved8[3];
#if defined(SNMOD_BASE_GEOMETRY_CAPTURE)
    uint32_t geometry_hash_low;
    uint32_t geometry_hash_high;
#endif
    uint8_t interior_parent_guid[16];
    float interior_local_pose[7];
    EventStreamStamp stream;
};

struct WorldEventAckPacket {
    PacketHeader header;
    uint32_t id;
    uint32_t origin_id;
    uint32_t sequence;
    EventStreamStamp stream;
};

struct WorldEventStatusPacket {
    PacketHeader header;
    uint32_t id;
    EventStreamStamp stream;
    uint32_t latest_sequence;
    uint32_t oldest_sequence;
};

struct TimePacket {
    PacketHeader header;
    double time_passed;
    double rate;
};

struct SessionPresencePacket {
    PacketHeader header;
    uint16_t protocol_version;
    uint16_t packet_size;
    uint32_t sender_id;
    uint32_t sequence;
    uint32_t session_epoch;
    uint32_t host_id;
    uint8_t flags;
    uint8_t player_count;
    uint8_t max_players;
    uint8_t reserved;
    uint8_t session_id[16];
    uint8_t content_guid[16];
    char slot[24];
    char game_build[kGameBuildCapacity];
    char mod_version[kModVersionCapacity];
    uint32_t world_gen;
    menu_lobby::Presence lobby;
};

struct JoinRequestPacket {
    PacketHeader header;
    uint16_t protocol_version;
    uint16_t packet_size;
    uint32_t sender_id;
    uint32_t target_host_id;
    uint32_t session_epoch;
    uint8_t session_id[16];
    uint64_t request_nonce;
};

struct JoinReplyPacket {
    PacketHeader header;
    uint16_t protocol_version;
    uint16_t packet_size;
    uint32_t sender_id;
    uint32_t recipient_id;
    uint32_t session_epoch;
    uint8_t session_id[16];
    uint64_t request_nonce;
    uint8_t status;
    uint8_t reason;
    uint8_t reserved[2];
};

struct SessionLeavePacket {
    PacketHeader header;
    uint16_t protocol_version;
    uint16_t packet_size;
    uint32_t sender_id;
    uint32_t host_id;
    uint32_t session_epoch;
    uint8_t session_id[16];
};
#pragma pack(pop)

static_assert(sizeof(PacketHeader) == 8, "header");
static_assert(sizeof(HelloPacket) == 16, "hello");
static_assert(sizeof(StatePacket) == 172, "state with interior identity and held tool world pose");
static_assert(sizeof(VehiclePacket) == 72 + kVehicleObjectIdSize, "vehicle");
static_assert(sizeof(WorldRequestPacket) == 12, "world request");
static_assert(sizeof(WorldManifestPacket) == 244, "manifest with saved entity cells");
static_assert(sizeof(WorldChunkPacket) == 1048, "chunk");
static_assert(sizeof(WorldAckPacket) == 20, "world ack");
static_assert(sizeof(WorldCompletePacket) == 16, "complete");
#if defined(SNMOD_BASE_GEOMETRY_CAPTURE)
static_assert(sizeof(WorldEventPacket) == 352, "event with interior pose, geometry fingerprint and stream");
static_assert(sizeof(WorldEvent) == 312, "event game-side carrier with interior pose");
static_assert(offsetof(WorldEventPacket, geometry_hash_low) == 272 &&
              offsetof(WorldEvent, geometry_hash_low) == 260, "geometry fingerprint wire offset");
#else
static_assert(sizeof(WorldEventPacket) == 344, "event");
static_assert(sizeof(WorldEvent) == 304, "event game-side carrier");
#endif
static_assert(sizeof(EventStreamStamp) == 28, "event session and initial delivery boundary");
static_assert(sizeof(WorldEventPacket) == sizeof(WorldEvent) + 40, "event wire mirror");
static_assert(sizeof(WorldEventAckPacket) == 48, "event ack");
static_assert(sizeof(WorldEventStatusPacket) == 48, "event stream status");
static_assert(sizeof(TimePacket) == 24, "time");
static_assert(sizeof(SessionPresencePacket) == 181, "session presence");
static_assert(sizeof(JoinRequestPacket) == 48, "join request");
static_assert(sizeof(JoinReplyPacket) == 52, "join reply");
static_assert(sizeof(SessionLeavePacket) == 40, "session leave");

int g_socket = -1;
uint32_t g_local_id = 0;
PeerState g_peers[kMaxPeers];
VehicleState g_vehicles[kMaxVehicles];

static unsigned long long g_rx_hello = 0;
static unsigned long long g_rx_state = 0;
static unsigned long long g_rx_other = 0;
static unsigned long long g_rx_bytes = 0;

void net_rx_stats(unsigned long long* hello, unsigned long long* state,
                  unsigned long long* other, unsigned long long* bytes) {
    *hello = g_rx_hello;
    *state = g_rx_state;
    *other = g_rx_other;
    *bytes = g_rx_bytes;
}

unsigned long long net_rx_hello() { return g_rx_hello; }
unsigned long long net_rx_state() { return g_rx_state; }
unsigned long long net_rx_other() { return g_rx_other; }
unsigned long long net_rx_bytes() { return g_rx_bytes; }
double g_next_hello = 0.0;
uint32_t g_next_sequence = 0;

double g_next_time = 0.0;
pthread_mutex_t g_time_lock = PTHREAD_MUTEX_INITIALIZER;
double g_local_time = 0.0;
double g_local_rate = 0.0;
bool g_local_time_in_game = false;
double g_host_time = 0.0;
double g_host_time_at = 0.0;
double g_host_rate = 0.0;
bool g_host_time_valid = false;

pthread_t g_pump;
bool g_pump_running = false;

constexpr uint64_t kWatchdogStallMs = 60000;
volatile uint64_t g_pump_beat_ms = 0;
pthread_t g_watchdog;
bool g_watchdog_running = false;

static uint64_t MonotonicMs() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void* WatchdogMain(void*) {
    pthread_setname_np(pthread_self(), "rlds.watchdog");
    while (g_watchdog_running) {
        usleep(5 * 1000 * 1000);
        uint64_t now_ms = MonotonicMs();
        uint64_t beat = g_pump_beat_ms;
        if (beat == 0) continue;
        uint64_t stall = now_ms - beat;
        if (stall <= kWatchdogStallMs) continue;
        LOG_ERROR("watchdog: pump heartbeat stale for %llu ms (thread wedged on a lock?) - aborting for a tombstone",
                  (unsigned long long)stall);
        usleep(500 * 1000);
        abort();
    }
    return nullptr;
}


int send_to(const void* data, size_t size, const struct sockaddr_in& addr,
            int* error_out = nullptr);

struct OfferFile {
    char name[32];
    uint32_t size;
    uint32_t checksum;
    uint8_t* data;
};

struct WorldOffer {
    bool valid;
    char slot[24];
    int file_count;
    OfferFile files[kWorldFileCount];
    size_t total_bytes;
    uint64_t generation;
    int refs;
};

struct WorldGuest {
    bool active;
    uint32_t id;
    struct sockaddr_in raw;
    char slot[24];
    int file_count;
    struct {
        uint32_t size;
        uint32_t checksum;
    } files[kWorldFileCount];
    uint32_t total_chunks;
    uint32_t acked;
    uint32_t sent_upto;
    double last_send;
    uint32_t resends;
    bool finished;
    bool request_seen;
    bool slot_known;
    struct WorldOffer* snapshot;
    double last_activity;
};

pthread_mutex_t g_offer_lock = PTHREAD_MUTEX_INITIALIZER;
WorldOffer* g_offer_snapshot = nullptr;
uint64_t g_offer_generation = 0;
WorldGuest g_guests[kWorldMaxGuests];

void offer_release_locked(WorldOffer* snap) {
    if (!snap) return;
    if (--snap->refs > 0) return;
    for (int i = 0; i < kWorldFileCount; i++) free(snap->files[i].data);
    free(snap);
}

void offer_acquire_locked(WorldOffer* snap) {
    if (snap) snap->refs++;
}

void offer_release(WorldOffer* snap) {
    if (!snap) return;
    pthread_mutex_lock(&g_offer_lock);
    offer_release_locked(snap);
    pthread_mutex_unlock(&g_offer_lock);
}

pthread_mutex_t g_handoff_lock = PTHREAD_MUTEX_INITIALIZER;
WorldHandoffState g_handoff_state = kWorldHandoffIdle;
char g_handoff_slot[24] = {0};
char g_handoff_detail[128] = {0};


constexpr int kEventRingSize = 1024;
constexpr int kEventRingMask = kEventRingSize - 1;
constexpr double kEventResendInterval = 0.25;
constexpr int kEventSendWindow = 8;
constexpr int kEventRecipientSlots = 64;

const char* event_kind_name(uint8_t kind) {
    switch (kind) {
        case kWorldEventPickup: return "pickup";
        case kWorldEventDrop: return "drop";
        case kWorldEventBuild: return "build";
        case kWorldEventProgress: return "progress";
        case kWorldEventRemove: return "remove";
        case kWorldEventLockerContents: return "locker-contents";
        case kWorldEventFishPickup: return "fish-pickup";
        case kWorldEventSharedProgress: return "shared-progress";
        case kWorldEventLockerMotion: return "locker-motion";
        default: return "event";
    }
}

bool event_kind_known(uint8_t kind) {
    return kind == kWorldEventPickup || kind == kWorldEventDrop ||
           kind == kWorldEventBuild || kind == kWorldEventProgress ||
           kind == kWorldEventRemove || kind == kWorldEventLockerContents ||
           kind == kWorldEventFishPickup || kind == kWorldEventSharedProgress ||
           kind == kWorldEventLockerMotion;
}

struct EventSlot {
    bool used;
    WorldEvent event;
};

constexpr int kEventOriginSlots = kEventRecipientSlots;
constexpr int kEventPendingSize = 16;

struct EventOrigin {
    bool used;
    uint32_t id;
    bool seq_valid;
    uint32_t next_sequence;
    uint32_t stream_id;
    uint32_t first_sequence;
    bool history_lost;
    bool pending_used[kEventPendingSize];
    WorldEvent pending[kEventPendingSize];
};

struct EventRecipient {
    bool used;
    uint32_t id;
    uint32_t first_sequence;
    uint32_t acknowledged;
    uint32_t sent_through;
    bool history_lost;
    double last_send;
    double last_status;
    double last_report;
};

struct EventRing {
    uint32_t next_sequence;
    EventSlot slots[kEventRingSize];
    EventOrigin origins[kEventOriginSlots];
    EventRecipient recipients[kEventRecipientSlots];
    bool context_valid;
    uint8_t session_id[16];
    uint32_t epoch;
    uint32_t stream_id;
};

pthread_mutex_t g_event_lock = PTHREAD_MUTEX_INITIALIZER;
EventRing g_events;
uint32_t g_event_generation = 0;
unsigned long long g_event_rx = 0;
unsigned long long g_event_tx = 0;
unsigned long long g_event_dup = 0;

constexpr int kEventInboxSize = 64;
WorldEvent g_event_inbox[kEventInboxSize];
int g_event_inbox_head = 0;
int g_event_inbox_tail = 0;

bool inbox_push(const WorldEvent& event) {
    int next = (g_event_inbox_head + 1) % kEventInboxSize;
    if (next == g_event_inbox_tail) return false;
    g_event_inbox[g_event_inbox_head] = event;
    g_event_inbox_head = next;
    return true;
}

bool origin_has_pending(const EventOrigin* origin, uint32_t sequence) {
    for (int i = 0; i < kEventPendingSize; i++) {
        if (origin->pending_used[i] && origin->pending[i].sequence == sequence) {
            return true;
        }
    }
    return false;
}

bool origin_store_pending(EventOrigin* origin, const WorldEvent& event) {
    for (int i = 0; i < kEventPendingSize; i++) {
        if (origin->pending_used[i]) continue;
        origin->pending_used[i] = true;
        origin->pending[i] = event;
        return true;
    }
    return false;
}

void drain_pending(EventOrigin* origin) {
    bool progressed = true;
    while (progressed) {
        progressed = false;
        for (int i = 0; i < kEventPendingSize; i++) {
            if (!origin->pending_used[i]) continue;
            if (origin->pending[i].sequence != origin->next_sequence) continue;
            if (!inbox_push(origin->pending[i])) return;
            origin->pending_used[i] = false;
            origin->next_sequence++;
            ++g_event_rx;
            progressed = true;
        }
    }
}

void set_handoff(WorldHandoffState state, const char* slot, const char* detail);

uint32_t guest_total_chunks(const WorldGuest& guest) {
    uint32_t total = 0;
    for (int i = 0; i < kWorldFileCount; i++) total += chunks_for(guest.files[i].size);
    return total;
}

bool locate_chunk(const WorldGuest& guest, uint32_t ordinal, int* out_file, uint32_t* out_offset) {
    uint32_t remaining = ordinal;
    for (int i = 0; i < kWorldFileCount; i++) {
        uint32_t count = chunks_for(guest.files[i].size);
        if (remaining < count) {
            *out_file = i;
            *out_offset = remaining * kWorldChunkPayload;
            return true;
        }
        remaining -= count;
    }
    return false;
}

void set_handoff(WorldHandoffState state, const char* slot, const char* detail) {
    pthread_mutex_lock(&g_handoff_lock);
    const auto previous = g_handoff_state;
    g_handoff_state = state;
    snprintf(g_handoff_slot, sizeof(g_handoff_slot), "%s", slot ? slot : "");
    snprintf(g_handoff_detail, sizeof(g_handoff_detail), "%s", detail ? detail : "");
    pthread_mutex_unlock(&g_handoff_lock);
    if (previous != state) {
        if (state == kWorldHandoffReceiving) push_world_notice(WorldNotice::Receiving);
        if (state == kWorldHandoffWritten) push_world_notice(WorldNotice::Received);
        if (state == kWorldHandoffFailed) push_world_notice(WorldNotice::ReceiveFailed);
    }
    if (state == kWorldHandoffWritten && slot && *slot) {
        net_world_autoload_notify(slot, g_receive_generation);
    }
}

double monotonic_seconds();

WorldGuest* find_guest(uint32_t id) {    for (size_t i = 0; i < kWorldMaxGuests; i++) {
        if (g_guests[i].active && g_guests[i].id == id) return &g_guests[i];
    }
    return nullptr;
}

WorldGuest* claim_guest(uint32_t id, const struct sockaddr_in& addr) {
    if (id == g_local_id) return nullptr;

    WorldGuest* guest = find_guest(id);
    if (guest) {
        guest->raw = addr;
        guest->last_activity = monotonic_seconds();
        return guest;
    }

    for (size_t i = 0; i < kWorldMaxGuests; i++) {
        if (g_guests[i].active) continue;
        memset(&g_guests[i], 0, sizeof(g_guests[i]));
        g_guests[i].active = true;
        g_guests[i].id = id;
        g_guests[i].raw = addr;
        g_guests[i].last_activity = monotonic_seconds();
        LOG_INFO("world: guest %08x asked for the world", id);
        return &g_guests[i];
    }

    LOG_WARN("world: guest %08x refused, all %d transfer slots are busy", id, kWorldMaxGuests);
    return nullptr;
}

void release_guest(WorldGuest* guest) {
    if (!guest || !guest->active) return;
    if (guest->snapshot) offer_release(guest->snapshot);
    memset(guest, 0, sizeof(*guest));
}

void send_manifest(const WorldGuest& guest) {
    const WorldOffer* offer = guest.snapshot;
    if (!offer || !offer->valid) return;
    WorldManifestPacket packet{};
    packet.header.magic = kMagic;
    packet.header.type = kPacketWorldManifest;
    packet.id = g_local_id;
    packet.file_count = static_cast<uint8_t>(kWorldFileCount);
    snprintf(packet.slot, sizeof(packet.slot), "%s", offer->slot);
    for (int i = 0; i < kWorldFileCount; i++) {
        snprintf(packet.files[i].name, sizeof(packet.files[i].name), "%s",
                 offer->files[i].name);
        packet.files[i].size = offer->files[i].size;
        packet.files[i].checksum = offer->files[i].checksum;
    }
    packet.generation = static_cast<uint32_t>(offer->generation);
    send_to(&packet, sizeof(packet), guest.raw);
}

void send_refuse(const WorldGuest& guest, const char* why) {
    WorldCompletePacket packet{};
    packet.header.magic = kMagic;
    packet.header.type = kPacketWorldRefuse;
    packet.id = g_local_id;
    packet.ok = 0;
    send_to(&packet, sizeof(packet), guest.raw);
    LOG_WARN("world: refused guest %08x: %s", guest.id, why);
}

void guest_progress(const WorldManifest& manifest, uint32_t* out_chunks, bool* out_complete) {
    uint32_t chunks = 0;
    for (int i = 0; i < kWorldFileCount; i++) {
        uint32_t have = world_receive_contiguous(i);
        if (have >= chunks_for(manifest.files[i].size)) {
            chunks += chunks_for(manifest.files[i].size);
            continue;
        }
        *out_chunks = chunks + have;
        *out_complete = false;
        return;
    }
    *out_chunks = chunks;
    *out_complete = true;
}

void pump_guest(WorldGuest& guest, double now) {
    if(!session_world_servable(guest.slot_known ? guest.slot : nullptr)) {
        release_guest(&guest);return;
    }
    if (!guest.request_seen) return;
    guest.last_activity = now;

    if (guest.total_chunks == 0) {
        pthread_mutex_lock(&g_offer_lock);
        WorldOffer* snap = g_offer_snapshot;
        bool have_snapshot = snap && snap->valid;
        pthread_mutex_unlock(&g_offer_lock);

        if (!have_snapshot) {
            rebuild_offer_from_disk();
        }

        pthread_mutex_lock(&g_offer_lock);
        snap = g_offer_snapshot;
        if (!snap || !snap->valid) {
            pthread_mutex_unlock(&g_offer_lock);
            return;
        }
        offer_acquire_locked(snap);
        WorldOffer* previous = guest.snapshot;
        guest.snapshot = snap;
        snprintf(guest.slot, sizeof(guest.slot), "%s", snap->slot);
        guest.slot_known = true;
        for (int i = 0; i < kWorldFileCount; i++) {
            guest.files[i].size = snap->files[i].size;
            guest.files[i].checksum = snap->files[i].checksum;
        }
        uint64_t generation = snap->generation;
        size_t total_bytes = snap->total_bytes;
        pthread_mutex_unlock(&g_offer_lock);
        if (previous && previous != snap) offer_release(previous);

        guest.total_chunks = guest_total_chunks(guest);
        guest.acked = 0;
        guest.sent_upto = 0;
        send_manifest(guest);
        push_world_notice(WorldNotice::Sending);
        LOG_INFO("world: offering slot %s to %08x (gen %llu), %zu bytes in %u chunks",
                 guest.slot, guest.id, (unsigned long long)generation, total_bytes,
                 guest.total_chunks);
        return;
    }

    if (guest.acked >= guest.total_chunks) {
        if (!guest.finished) {
            guest.finished = true;
            LOG_INFO("world: guest %08x received all %u chunks of slot %s, %u window repeats",
                     guest.id, guest.total_chunks, guest.slot, guest.resends);
        }
        return;
    }

    uint32_t target = guest.acked + kWorldChunkWindow;
    if (target > guest.total_chunks) target = guest.total_chunks;

    bool behind = guest.sent_upto < target;
    bool timed_out = (now - guest.last_send) >= kWorldChunkTimeout;
    if (!behind && !timed_out) return;

    for (uint32_t ordinal = guest.acked; ordinal < target; ordinal++) {
        int file_index = 0;
        uint32_t offset = 0;
        if (!locate_chunk(guest, ordinal, &file_index, &offset)) return;

        uint32_t remaining = guest.files[file_index].size - offset;
        uint32_t take = remaining < kWorldChunkPayload ? remaining : kWorldChunkPayload;

        WorldChunkPacket packet{};
        packet.header.magic = kMagic;
        packet.header.type = kPacketWorldChunk;
        packet.id = g_local_id;
        packet.file_index = static_cast<uint8_t>(file_index);
        packet.offset = offset;
        packet.payload_size = static_cast<uint16_t>(take);
        memcpy(packet.payload, guest.snapshot->files[file_index].data + offset, take);
        send_to(&packet, sizeof(packet), guest.raw);
    }

    if (guest.sent_upto > 0 && guest.sent_upto == target && !behind) guest.resends++;
    guest.sent_upto = target;
    guest.last_send = now;
}

pthread_mutex_t g_peers_lock;
pthread_once_t g_peers_lock_once = PTHREAD_ONCE_INIT;
struct RemotePresence {
    bool valid;
    bool protocol_v3;
    uint32_t sequence;
    uint32_t epoch;
    uint32_t host_id;
    uint8_t flags;
    uint8_t player_count;
    uint8_t max_players;
    uint8_t session_id[16];
    uint8_t content_guid[16];
    uint32_t world_gen;
    char slot[24];
    char game_build[kGameBuildCapacity];
    char mod_version[kModVersionCapacity];
    double last_presence;
    menu_lobby::Presence lobby;
    bool join_accepted;
    uint8_t admitted_session[16];
    uint32_t admitted_epoch;
    uint64_t last_join_nonce;
    bool cached_reply_valid;
    JoinReplyPacket cached_reply;
};
RemotePresence g_remote[kMaxPeers];

bool join_grant_matches(const RemotePresence& remote, const uint8_t session[16], uint32_t epoch) {
    return remote.join_accepted && remote.admitted_epoch == epoch &&
           memcmp(remote.admitted_session, session, 16) == 0;
}

struct PoseStreamStats {
    unsigned long long tx_ok, tx_failed, rx_seen, rx_applied, rx_blocked, rx_stale;
    double last_rx, last_applied;
    int last_send_errno;
    const char* last_rx_block;
};
PoseStreamStats g_pose_stream[kMaxPeers]{};

void init_peers_lock() {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_peers_lock, &attr);
    pthread_mutexattr_destroy(&attr);
}

pthread_mutex_t g_state_lock = PTHREAD_MUTEX_INITIALIZER;
LocalState g_local{};
double g_local_publish_at = 0.0;
uint64_t g_local_serial = 0;
struct SentPose {
    uint32_t recipient;
    uint32_t sequence;
    double sent_at;
};
constexpr size_t kSentPoseHistory = 128;
SentPose g_sent_poses[kSentPoseHistory]{};
size_t g_next_sent_pose = 0;
VehicleState g_local_vehicle{};

struct LocalSession {
    pthread_mutex_t lock;
    SessionState state;
    SessionJoinStatus reason;
    char detail[128];
    bool active;
    bool world_active;
    bool local_has_world;
    bool local_member;
    bool local_host;
    SessionLaunchRole launch_role;
    bool role_reset_pending;
    bool resume_host_slot;
    uint32_t epoch;
    uint32_t host_id;
    uint32_t presence_sequence;
    uint8_t session_id[16];
    uint8_t content_guid[16];
    bool content_guid_valid;
    char slot[24];
    bool selected;
    uint32_t selected_host;
    uint32_t selected_epoch;
    uint8_t selected_session[16];
    uint8_t selected_guid[16];
    char selected_slot[24];
    uint64_t join_nonce;
    bool join_request_pending;
    bool join_accepted;
    double join_started;
    double last_join_send;
    double join_retry_after;
    double last_host_presence;
    double election_started;
    bool presence_dirty;
    bool explicit_leave;
    double leave_cooldown_until;
    double world_request_last;
    bool world_refresh_pending;
    uint32_t host_world_gen_seen;
};

LocalSession g_session = {PTHREAD_MUTEX_INITIALIZER};
struct LocalLobby {
    menu_lobby::Presence presence;
    SessionLaunchRole previous_role;
    bool open;
    bool entered_world;
    bool room_lost;
};
LocalLobby g_lobby{};

void rebuild_offer_from_disk() {
    static double last_attempt = 0.0;
    double now = monotonic_seconds();
    if (now - last_attempt < 2.0) return;
    last_attempt = now;

    char serve_slot[24]{};
    pthread_mutex_lock(&g_session.lock);
    bool can_serve = g_session.active && g_session.local_member && g_session.slot[0];
    if (can_serve) snprintf(serve_slot, sizeof(serve_slot), "%s", g_session.slot);
    pthread_mutex_unlock(&g_session.lock);
    if (!can_serve) return;
    WorldPayload disk;
    if (world_disk_capture(serve_slot, &disk)) {
        net_offer_world(&disk, serve_slot);
        world_payload_free(&disk);
        LOG_INFO("world: offer was cleared, rebuilt it from the slot on disk");
    }
}

void adopt_received_world_identity(uint32_t generation) {
    uint8_t received_guid[16]{};
    if (!world_receive_content_guid(received_guid)) return;
    pthread_mutex_lock(&g_session.lock);
    memcpy(g_session.content_guid, received_guid, sizeof(g_session.content_guid));
    g_session.content_guid_valid = true;
    g_session.host_world_gen_seen = generation;
    g_session.world_refresh_pending = false;
    pthread_mutex_unlock(&g_session.lock);
}
double monotonic_seconds() {    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) / 1e9;
}

void sleep_millis(long millis) {
    struct timespec ts;
    ts.tv_sec = millis / 1000;
    ts.tv_nsec = (millis % 1000) * 1000000L;
    nanosleep(&ts, nullptr);
}

uint32_t make_local_id() {
    struct timeval tv;
    gettimeofday(&tv, nullptr);
    uint32_t seed = static_cast<uint32_t>(tv.tv_sec) ^ static_cast<uint32_t>(tv.tv_usec);
    seed ^= seed << 13;
    seed ^= seed >> 17;
    seed ^= seed << 5;
    return seed ? seed : 1;
}

void session_set_state_locked(SessionState state, SessionJoinStatus reason, const char* detail) {
    if (g_session.state == state && g_session.reason == reason &&
        strcmp(g_session.detail, detail ? detail : "") == 0) {
        return;
    }
    g_session.state = state;
    g_session.reason = reason;
    snprintf(g_session.detail, sizeof(g_session.detail), "%s", detail ? detail : "");
    g_session.presence_dirty = true;
    LOG_INFO("session state: state=%d reason=%d detail=%s", int(state), int(reason),
             g_session.detail);
}

bool random_bytes(uint8_t* out, size_t size) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t done = 0;
        while (done < size) {
            ssize_t got = read(fd, out + done, size - done);
            if (got <= 0) break;
            done += static_cast<size_t>(got);
        }
        close(fd);
        if (done == size) return true;
    }
    struct timeval tv{};
    gettimeofday(&tv, nullptr);
    uint64_t state = (static_cast<uint64_t>(tv.tv_sec) << 32) ^ tv.tv_usec ^
                     (static_cast<uint64_t>(g_local_id) << 17);
    for (size_t i = 0; i < size; ++i) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out[i] = static_cast<uint8_t>(state >> 24);
    }
    return false;
}

bool fixed_string_valid(const char* value, size_t capacity) {
    if (!value || capacity == 0) return false;
    const void* end = memchr(value, '\0', capacity);
    if (!end) return false;
    for (const char* p = value; p < static_cast<const char*>(end); ++p) {
        if (static_cast<unsigned char>(*p) < 0x20) return false;
    }
    return true;
}

bool fixed_string_zero_padded(const char* value, size_t capacity) {
    if (!fixed_string_valid(value, capacity)) return false;
    const char* end = static_cast<const char*>(memchr(value, '\0', capacity));
    for (const char* p = end; p < value + capacity; ++p)
        if (*p != '\0') return false;
    return true;
}

bool header_reserved_zero(const PacketHeader& header) {
    return header.reserved[0] == 0 && header.reserved[1] == 0 &&
           header.reserved[2] == 0;
}

bool bytes_nonzero(const uint8_t* value, size_t size) {
    uint8_t bits = 0;
    for (size_t i = 0; i < size; ++i) bits |= value[i];
    return bits != 0;
}

bool same_session(const uint8_t a[16], const uint8_t b[16]) {
    return memcmp(a, b, 16) == 0;
}

bool same_content(const uint8_t a[16], const uint8_t b[16]) {
    return memcmp(a, b, 16) == 0;
}

void fill_address(const struct sockaddr_in& addr, char* out) {
    const char* text = inet_ntoa(addr.sin_addr);
    snprintf(out, 16, "%s", text ? text : "0.0.0.0");
}

PeerState* find_peer_by_id(uint32_t id) {
    for (size_t i = 0; i < kMaxPeers; i++) {
        if (g_peers[i].active && g_peers[i].id == id) return &g_peers[i];
    }
    return nullptr;
}

int peer_index_by_id(uint32_t id) {
    for (size_t i = 0; i < kMaxPeers; ++i) {
        if (g_peers[i].active && g_peers[i].id == id) return static_cast<int>(i);
    }
    return -1;
}

PeerState* claim_peer(uint32_t id, const struct sockaddr_in& addr, double now) {
    if (id == g_local_id) return nullptr;

    PeerState* existing = find_peer_by_id(id);
    if (existing) {
        if (existing->raw.sin_addr.s_addr != addr.sin_addr.s_addr ||
            existing->raw.sin_port != addr.sin_port) {
            char address[16]{};
            fill_address(addr, address);
            LOG_INFO("peer endpoint: %08x %s:%u -> %s:%u", id, existing->address,
                     existing->port, address, ntohs(addr.sin_port));
        }
        existing->last_seen = now;
        existing->port = ntohs(addr.sin_port);
        existing->raw = addr;
        fill_address(addr, existing->address);
        return existing;
    }

    for (size_t i = 0; i < kMaxPeers; i++) {
        if (g_peers[i].active) continue;
        memset(&g_peers[i], 0, sizeof(g_peers[i]));
        memset(&g_remote[i], 0, sizeof(g_remote[i]));
        g_pose_stream[i] = {};
        g_peers[i].active = true;
        g_peers[i].id = id;
        g_peers[i].port = ntohs(addr.sin_port);
        g_peers[i].last_seen = now;
        g_peers[i].last_sent = 0.0;
        g_peers[i].raw = addr;
        fill_address(addr, g_peers[i].address);
        LOG_INFO("peer %08x joined from %s:%u", id, g_peers[i].address, g_peers[i].port);
        return &g_peers[i];
    }
    return nullptr;
}

constexpr double kSendErrorInterval = 15.0;
int send_to(const void* data, size_t size, const struct sockaddr_in& addr,
            int* error_out) {
    if (error_out) *error_out = 0;
    if (g_socket < 0) {
        if (error_out) *error_out = EBADF;
        return -1;
    }
    int sent = static_cast<int>(sendto(g_socket, data, size, 0,
                                        reinterpret_cast<const struct sockaddr*>(&addr),
                                        sizeof(addr)));
    if (sent < 0) {
        int err = errno;
        if (error_out) *error_out = err;
        char key[64];
        snprintf(key, sizeof(key), "%s:%u", inet_ntoa(addr.sin_addr), ntohs(addr.sin_port));

        struct ErrorMemo {
            char key[64];
            double next;
        };
        static ErrorMemo memos[8] = {};
        double now = monotonic_seconds();
        ErrorMemo* slot = nullptr;
        for (ErrorMemo& memo : memos) {
            if (strcmp(memo.key, key) == 0) {
                slot = &memo;
                break;
            }
        }
        if (!slot) {
            for (ErrorMemo& memo : memos) {
                if (memo.key[0] == '\0') {
                    slot = &memo;
                    break;
                }
            }
        }
        if (!slot) slot = &memos[0];
        if (now >= slot->next) {
            snprintf(slot->key, sizeof(slot->key), "%s", key);
            slot->next = now + kSendErrorInterval;
            LOG_WARN("sendto %s failed: %s", key, strerror(err));
        }
    }
    return sent;
}

bool is_wifi_interface(const char* name) { return strncmp(name, "wlan", 4) == 0; }
bool is_cellular_interface(const char* name) {
    return strncmp(name, "rmnet", 5) == 0 || strncmp(name, "ccmni", 5) == 0 ||
           strncmp(name, "pdp", 3) == 0;
}

bool broadcast_for_interface(struct ifaddrs* interfaces, bool wifi_only,
                             struct sockaddr_in* out) {
    for (struct ifaddrs* it = interfaces; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
        if (!it->ifa_netmask) continue;
        if (!(it->ifa_flags & IFF_UP) || (it->ifa_flags & IFF_LOOPBACK)) continue;
        if (wifi_only) {
            if (!is_wifi_interface(it->ifa_name)) continue;
        } else if (is_cellular_interface(it->ifa_name)) {
            continue;
        }

        uint32_t ip = ntohl(reinterpret_cast<struct sockaddr_in*>(it->ifa_addr)->sin_addr.s_addr);
        uint32_t mask = ntohl(reinterpret_cast<struct sockaddr_in*>(it->ifa_netmask)->sin_addr.s_addr);
        if (ip == 0 || mask == 0) continue;

        out->sin_addr.s_addr = htonl(ip | ~mask);
        static bool logged = false;
        if (!logged) {
            logged = true;
            LOG_INFO("broadcast target %s via %s", inet_ntoa(out->sin_addr), it->ifa_name);
        }
        return true;
    }
    return false;
}

void fill_subnet_broadcast(struct sockaddr_in* out) {
    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons(kLanPort);
    out->sin_addr.s_addr = htonl(INADDR_BROADCAST);

    struct ifaddrs* interfaces = nullptr;
    if (getifaddrs(&interfaces) != 0) return;

    if (!broadcast_for_interface(interfaces, true, out)) {
        broadcast_for_interface(interfaces, false, out);
    }
    freeifaddrs(interfaces);
}

void send_hello() {
    HelloPacket packet{};
    packet.header.magic = kMagic;
    packet.header.type = kPacketHello;
    packet.id = g_local_id;
    packet.flags = net_session_is_host() ? kHelloIsHost : 0u;

    struct sockaddr_in broadcast{};
    fill_subnet_broadcast(&broadcast);
    send_to(&packet, sizeof(packet), broadcast);

    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxPeers; i++) {
        if (!g_peers[i].active) continue;
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(g_peers[i].port);
        inet_pton(AF_INET, g_peers[i].address, &addr.sin_addr);
        send_to(&packet, sizeof(packet), addr);
    }
    pthread_mutex_unlock(&g_peers_lock);
}

bool local_session_copy(SessionPresencePacket* packet, uint8_t* local_flags_out = nullptr) {
    if (!packet) return false;
    memset(packet, 0, sizeof(*packet));
    pthread_mutex_lock(&g_session.lock);
    packet->header.magic = kMagic;
    packet->header.type = kPacketSessionPresence;
    packet->protocol_version = kSessionProtocolVersion;
    packet->packet_size = sizeof(*packet);
    packet->sender_id = g_local_id;
    packet->sequence = ++g_session.presence_sequence;
    packet->session_epoch = g_session.epoch;
    packet->host_id = g_session.host_id;
    if (g_session.local_host && g_session.local_member) packet->flags |= kSessionFlagIsHost;
    if (g_session.local_has_world && g_session.local_member)
        packet->flags |= kSessionFlagHasWorld;
    if (g_session.local_member) packet->flags |= kSessionFlagMember;
    if (g_session.local_member)
        memcpy(packet->session_id, g_session.session_id, sizeof(packet->session_id));
    if (g_session.local_member && g_session.content_guid_valid)
        memcpy(packet->content_guid, g_session.content_guid, sizeof(packet->content_guid));
    snprintf(packet->slot, sizeof(packet->slot), "%s", g_session.slot);
    packet->lobby = g_lobby.presence;
    pthread_mutex_unlock(&g_session.lock);
    pthread_mutex_lock(&g_offer_lock);
    packet->world_gen = (g_offer_snapshot && g_offer_snapshot->valid)
                            ? static_cast<uint32_t>(g_offer_snapshot->generation)
                            : 0;
    pthread_mutex_unlock(&g_offer_lock);

    packet->max_players = static_cast<uint8_t>(kMaxPeers + 1);
    snprintf(packet->game_build, sizeof(packet->game_build), "%s", kGameBuild);
    snprintf(packet->mod_version, sizeof(packet->mod_version), "%s", kModVersion);
    if (local_flags_out) *local_flags_out = packet->flags;

    uint8_t players = (packet->flags & kSessionFlagIsHost) &&
                              (packet->flags & kSessionFlagHasWorld)
                          ? 1
                          : 0;
    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxPeers; ++i) {
        const RemotePresence& remote = g_remote[i];
        if (!g_peers[i].active || !remote.valid ||
            (remote.flags & kSessionFlagMember) == 0 ||
            (remote.flags & kSessionFlagHasWorld) == 0 ||
            !same_session(remote.session_id, packet->session_id)) {
            continue;
        }
        if (players < packet->max_players) ++players;
    }
    pthread_mutex_unlock(&g_peers_lock);
    packet->player_count = players;
    return true;
}

void send_session_presence() {
    SessionPresencePacket packet{};
    local_session_copy(&packet);
    struct sockaddr_in broadcast{};
    fill_subnet_broadcast(&broadcast);
    send_to(&packet, sizeof(packet), broadcast);

    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxPeers; ++i) {
        if (!g_peers[i].active) continue;
        send_to(&packet, sizeof(packet), g_peers[i].raw);
    }
    pthread_mutex_unlock(&g_peers_lock);
    pthread_mutex_lock(&g_session.lock);
    g_session.presence_dirty = false;
    pthread_mutex_unlock(&g_session.lock);
}

#include "session_peer_gate.inc"

int send_state(const PeerState& peer, const LocalState& local, int* error_out) {
    StatePacket packet{};
    packet.header.magic = kMagic;
    packet.header.type = kPacketState;
    packet.id = g_local_id;
    packet.sequence = ++g_next_sequence;
    packet.x = local.x;
    packet.y = local.y;
    packet.z = local.z;
    packet.yaw = local.yaw;
    packet.pitch = local.pitch;
    packet.view_yaw = local.view_yaw;
    packet.flags = local.flags;
    int float_count = local.anim_float_count;
    if (float_count < 0) float_count = 0;
    if (float_count > kNetAnimFloats) float_count = kNetAnimFloats;
    packet.anim_float_count = static_cast<uint8_t>(float_count);
    for (int i = 0; i < float_count; i++) {
        packet.anim_floats[i] = local.anim_floats[i];
    }
    packet.anim_underwater = local.anim_underwater;
    packet.anim_cinematics = local.anim_cinematics;
    packet.held_tech = local.held_tech;
    packet.suit_tech = local.suit_tech;
    packet.fins_tech = local.fins_tech;
    packet.head_tech = local.head_tech;
    memcpy(packet.environment_id,local.environment_id,sizeof(packet.environment_id));
    HeldRotation rotation{};
    packet.held_rotation_valid=local.held_tech && local.held_rotation_valid &&
        held_rotation_normalize(local.held_rotation,&rotation);
    packet.held_rotation=rotation;
    packet.flags&=~kFlagHeldWorldPose;
    if (local.held_tech==751 && packet.held_rotation_valid &&
        (local.flags&kFlagHeldWorldPose) && held_offset_valid(local.held_offset)) {
        packet.flags|=kFlagHeldWorldPose;
        packet.held_offset=local.held_offset;
    }
    const double now = monotonic_seconds();
    const int sent = send_to(&packet, sizeof(packet), peer.raw, error_out);
    if (sent == sizeof(packet)) {
        pthread_mutex_lock(&g_state_lock);
        g_sent_poses[g_next_sent_pose] = {peer.id, packet.sequence, now};
        g_next_sent_pose = (g_next_sent_pose + 1) % kSentPoseHistory;
        pthread_mutex_unlock(&g_state_lock);
    }
    return sent;
}

void send_vehicle(const PeerState& peer, const VehicleState& vehicle) {
    VehiclePacket packet{};
    packet.header.magic = kMagic;
    packet.header.type = kPacketVehicle;
    packet.id = g_local_id;
    packet.sequence = ++g_next_sequence;
    memcpy(packet.guid, vehicle.guid, sizeof(packet.guid));
    memcpy(packet.classId, vehicle.classId, sizeof(packet.classId));
    memcpy(packet.object_id, vehicle.object_id, sizeof(packet.object_id));
    packet.x = vehicle.x;
    packet.y = vehicle.y;
    packet.z = vehicle.z;
    packet.yaw = vehicle.yaw;
    packet.pitch = vehicle.pitch;
    packet.roll = vehicle.roll;
    send_to(&packet, sizeof(packet), peer.raw);
}

bool authorize_world_sender(uint32_t id, const struct sockaddr_in& addr, bool from_host) {
    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);
    int index = peer_index_by_id(id);
    bool authorized = false;
    if (index >= 0) {
        const RemotePresence& remote = g_remote[index];
        bool same_address = g_peers[index].raw.sin_addr.s_addr == addr.sin_addr.s_addr &&
                            g_peers[index].raw.sin_port == addr.sin_port;
        bool fresh_presence = monotonic_seconds() - remote.last_presence <= kPeerTimeout;
        pthread_mutex_lock(&g_session.lock);
        bool same = fresh_presence && g_session.local_member && remote.valid && remote.protocol_v3 &&
                    same_session(remote.session_id, g_session.session_id) &&
                    remote.epoch == g_session.epoch && same_address;
        if (from_host) {
            authorized = same && !g_session.local_host && g_session.join_accepted &&
                         id == g_session.host_id && remote.host_id == id &&
                         (remote.flags & (kSessionFlagIsHost | kSessionFlagMember)) ==
                             (kSessionFlagIsHost | kSessionFlagMember);
        } else {
            bool accepted_member = join_grant_matches(remote, g_session.session_id, g_session.epoch) ||
                                   (g_session.epoch > 1 &&
                                    (remote.flags & kSessionFlagMember));
            authorized = same && g_session.local_host && accepted_member &&
                         remote.host_id == g_local_id;
        }
        pthread_mutex_unlock(&g_session.lock);
    }
    pthread_mutex_unlock(&g_peers_lock);
    return authorized;
}

#if defined(SNMOD_BASE_GEOMETRY_CAPTURE)
#include "base_geometry_channel.inc"
#include "creature_motion_channel.inc"
#endif

void handle_world_packet(const uint8_t* data, size_t size, const struct sockaddr_in& addr,
                         double now) {
    if (size < sizeof(PacketHeader)) return;

    PacketHeader header{};
    memcpy(&header, data, sizeof(header));
    if (header.type >= kPacketWorldRequest && header.type <= kPacketWorldRefuse) {
        if (size < sizeof(PacketHeader) + sizeof(uint32_t)) return;
        uint32_t sender_id = 0;
        memcpy(&sender_id, data + sizeof(PacketHeader), sizeof(sender_id));
        bool from_host = header.type == kPacketWorldManifest ||
                         header.type == kPacketWorldChunk ||
                         header.type == kPacketWorldRefuse;
        if (!authorize_world_sender(sender_id, addr, from_host)) {
            LOG_WARN("world: packet type %u from unjoined/out-of-session peer %08x rejected",
                     header.type, sender_id);
            return;
        }
    }

    if (header.type == kPacketWorldRequest) {
        if (size < sizeof(WorldRequestPacket)) return;
        WorldRequestPacket packet{};
        memcpy(&packet, data, sizeof(packet));
        if (packet.id == g_local_id) return;

        pthread_mutex_lock(&g_offer_lock);
        bool can_serve = g_offer_snapshot && g_offer_snapshot->valid;
        pthread_mutex_unlock(&g_offer_lock);
        if (!can_serve) {
            char probe_slot[24]{};
            pthread_mutex_lock(&g_session.lock);
            bool host_path = g_session.active && g_session.local_host &&
                             g_session.local_has_world && g_session.local_member &&
                             g_session.slot[0];
            if (host_path) snprintf(probe_slot, sizeof(probe_slot), "%s", g_session.slot);
            pthread_mutex_unlock(&g_session.lock);
            can_serve = host_path && world_disk_ready(probe_slot);
        }

        if (!can_serve) {
            static WorldGuest unknown;
            memset(&unknown, 0, sizeof(unknown));
            unknown.id = packet.id;
            unknown.raw = addr;
            send_refuse(unknown, "no world loaded on this device");
            return;
        }
        WorldGuest* guest = claim_guest(packet.id, addr);
        if (!guest) return;
        guest->request_seen = true;
        if (!guest->slot_known) {
            pthread_mutex_lock(&g_offer_lock);
            if (g_offer_snapshot) {
                snprintf(guest->slot, sizeof(guest->slot), "%s", g_offer_snapshot->slot);
            }
            pthread_mutex_unlock(&g_offer_lock);
            guest->slot_known = true;
        }
        if (guest->total_chunks != 0 && guest->acked == 0 && guest->sent_upto != 0) {
            LOG_INFO("world: guest %08x restarted with empty buffers, rewinding", guest->id);
            guest->total_chunks = 0;
            guest->acked = 0;
            guest->sent_upto = 0;
            guest->last_send = 0.0;
        }
        return;
    }

    if (header.type == kPacketWorldManifest) {
        if (size < sizeof(WorldManifestPacket)) return;
        WorldManifestPacket packet{};
        memcpy(&packet, data, sizeof(packet));
        if (packet.id == g_local_id) return;

        world_reset_receive();

        if (!fixed_string_zero_padded(packet.slot, sizeof(packet.slot))) {
            set_handoff(kWorldHandoffFailed, "", "manifest slot name is malformed");
            return;
        }
        for (int i = 0; i < kWorldFileCount; i++) {
            if (!fixed_string_zero_padded(packet.files[i].name,
                                          sizeof(packet.files[i].name))) {
                set_handoff(kWorldHandoffFailed, packet.slot,
                            "manifest filename is malformed");
                return;
            }
        }

        WorldManifest manifest{};
        snprintf(manifest.slot, sizeof(manifest.slot), "%s", packet.slot);
        manifest.file_count = packet.file_count;
        for (int i = 0; i < kWorldFileCount; i++) {
            snprintf(manifest.files[i].name, sizeof(manifest.files[i].name), "%s",
                     packet.files[i].name);
            manifest.files[i].size = packet.files[i].size;
            manifest.files[i].checksum = packet.files[i].checksum;
        }
        g_receive_generation = packet.generation;

        if (!world_begin_receive(manifest)) {
            LOG_WARN("world: manifest from %08x rejected", packet.id);
            set_handoff(kWorldHandoffFailed, packet.slot, "manifest rejected");
            return;
        }
        if (g_connection_progress_host != packet.id ||
            g_connection_progress_generation != packet.generation) {
            g_connection_progress_host = packet.id;
            g_connection_progress_generation = packet.generation;
            g_connection_received_chunks = 0;
        }
        set_handoff(kWorldHandoffReceiving, manifest.slot, "receiving");
        return;
    }

    if (header.type == kPacketWorldAck) {
        if (size < sizeof(WorldAckPacket)) return;
        WorldAckPacket packet{};
        memcpy(&packet, data, sizeof(packet));
        if (packet.id == g_local_id) return;

        WorldGuest* guest = find_guest(packet.id);
        if (!guest || guest->total_chunks == 0) return;

        if (packet.received > guest->total_chunks) {
            LOG_WARN("world: guest %08x acked %u of %u chunks, clamped", guest->id,
                     packet.received, guest->total_chunks);
            packet.received = guest->total_chunks;
        }
        if (packet.received > guest->acked) {
            guest->acked = packet.received;
            LOG_INFO("world: guest %08x acknowledged %u/%u chunks", guest->id, guest->acked,
                     guest->total_chunks);
        }
        return;
    }

    if (header.type == kPacketWorldChunk) {
        if (size < sizeof(WorldChunkPacket)) return;
        WorldChunkPacket packet{};
        memcpy(&packet, data, sizeof(packet));
        if (packet.id == g_local_id) return;
        if (packet.payload_size == 0 || packet.payload_size > kWorldChunkPayload) return;

        if (!world_receive_chunk(packet.file_index, packet.offset, packet.payload,
                                 packet.payload_size)) {
            static double last_discard = -60.0;
            double now_s = monotonic_seconds();
            if (now_s - last_discard >= 5.0) {
                last_discard = now_s;
                LOG_WARN("world: chunk (file %d, offset %u) discarded, no receive buffers;"
                         " waiting for the guest to re-request",
                         packet.file_index, packet.offset);
            }
            return;
        }

        const WorldManifest* manifest = world_receive_manifest();
        if (!manifest) return;

        uint32_t received = 0;
        bool complete = false;
        guest_progress(*manifest, &received, &complete);
        if (received > g_connection_received_chunks) g_connection_received_chunks = received;

        if (complete) {
            char slot[sizeof(manifest->slot)];
            snprintf(slot, sizeof(slot), "%s", manifest->slot);

            bool ok = false;
            if (!world_receive_verify(*manifest)) {
                set_handoff(kWorldHandoffFailed, slot, "checksum mismatch, nothing written");
                world_reset_receive();
            } else {
                uint8_t received_guid[16]{};
                uint8_t expected_guid[16]{};
                pthread_mutex_lock(&g_session.lock);
                bool expected_valid = g_session.content_guid_valid &&
                                      !g_session.local_host &&
                                      g_session.local_member;
                bool allow_new_guid = g_session.world_refresh_pending;
                const bool preserve_local = expected_valid && g_session.launch_role==kLaunchGuest &&
                    !g_session.world_active && g_session.join_accepted && !g_session.explicit_leave;
                memcpy(expected_guid, g_session.content_guid, sizeof(expected_guid));
                pthread_mutex_unlock(&g_session.lock);
                bool guid_ok = expected_valid &&
                               world_receive_content_guid(received_guid) &&
                               (same_content(received_guid, expected_guid) ||
                                allow_new_guid);
                if (!guid_ok) {
                    LOG_ERROR("world: received content GUID does not match selected session");
                    set_handoff(kWorldHandoffFailed, slot, "content GUID mismatch, nothing written");
                    world_reset_receive();
                } else {
                    WorldSlotCheck slot_check = world_slot_exists(slot, *manifest);
                    const bool adopt_native = preserve_local && !world_slot_is_host_received(slot);
                    const bool restore_profile = slot_check == kWorldSlotMatches &&
                        world_slot_is_host_received(slot) && world_guest_receive_has_profile();
                    if (slot_check == kWorldSlotMatches && !adopt_native && !restore_profile) {
                        adopt_received_world_identity(g_receive_generation);
                        set_handoff(kWorldHandoffWritten, slot,
                                    "slot already on disk, all manifest files verified");
                        LOG_INFO("world: slot %s exactly matches manifest, skipping write", slot);
                        world_reset_receive();
                        ok = true;
                    } else if (slot_check == kWorldSlotConflict ||
                               (slot_check == kWorldSlotMatches && (adopt_native || restore_profile))) {
                        if (!world_slot_is_host_received(slot) && !preserve_local) {
                            set_handoff(kWorldHandoffFailed, slot,
                                        "existing slot conflicts; overwrite is forbidden");
                            world_reset_receive();
                        } else if (!world_write_slot(*manifest,preserve_local)) {
                            set_handoff(kWorldHandoffFailed, slot,
                                        "slot could not be written");
                            world_reset_receive();
                        } else {
                            adopt_received_world_identity(g_receive_generation);
                            set_handoff(kWorldHandoffWritten, slot,
                                        "peer-received slot refreshed from a newer host copy");
                            LOG_INFO("world: slot %s refreshed, waiting for the load step",
                                     slot);
                            ok = true;
                        }
                    } else if (slot_check == kWorldSlotCheckError) {
                        set_handoff(kWorldHandoffFailed, slot,
                                    "existing slot conflicts; overwrite is forbidden");
                        world_reset_receive();
                    } else if (!world_write_slot(*manifest)) {
                        set_handoff(kWorldHandoffFailed, slot, "slot could not be written");
                        world_reset_receive();
                    } else {
                        adopt_received_world_identity(g_receive_generation);
                        set_handoff(kWorldHandoffWritten, slot,
                                    "slot on disk, not loaded yet");
                        LOG_INFO("world: slot %s verified and written, waiting for the load step",
                                 slot);
                        ok = true;
                    }
                }
            }

            WorldCompletePacket done{};
            done.header.magic = kMagic;
            done.header.type = kPacketWorldComplete;
            done.id = g_local_id;
            done.ok = ok ? 1 : 0;
            send_to(&done, sizeof(done), addr);
            return;
        }

        WorldAckPacket ack{};
        ack.header.magic = kMagic;
        ack.header.type = kPacketWorldAck;
        ack.id = g_local_id;
        ack.file_index = packet.file_index;
        ack.received = received;
        send_to(&ack, sizeof(ack), addr);
        return;
    }

    if (header.type == kPacketWorldComplete) {
        if (size < sizeof(WorldCompletePacket)) return;
        WorldCompletePacket packet{};
        memcpy(&packet, data, sizeof(packet));
        if (packet.id == g_local_id) return;

        WorldGuest* guest = find_guest(packet.id);
        if (!guest) return;
        if (!packet.ok) {
            guest->total_chunks = 0;
            guest->acked = 0;
            guest->sent_upto = 0;
            guest->last_send = 0.0;
            guest->finished = false;
            LOG_WARN("world: guest %08x reported a failed transfer, rewound to chunk 0",
                     guest->id);
            return;
        }

        guest->finished = true;
        push_world_notice(WorldNotice::Sent);
        LOG_INFO("world: guest %08x confirmed slot %s is on its disk", guest->id, guest->slot);
        release_guest(guest);
        return;
    }

    if (header.type == kPacketWorldRefuse) {
        if (size < sizeof(WorldCompletePacket)) return;
        WorldCompletePacket packet{};
        memcpy(&packet, data, sizeof(packet));
        if (packet.id == g_local_id) return;

        WorldGuest* guest = find_guest(packet.id);
        if (guest && !guest->finished) {
            guest->finished = true;
            LOG_WARN("world: guest %08x refused the world transfer", guest->id);
        }
        return;
    }
}


#include "world_event_transport.inc"

void send_join_reply(const JoinReplyPacket& reply, const struct sockaddr_in& addr) {
    send_to(&reply, sizeof(reply), addr);
}

void handle_presence_locked(const uint8_t* data, size_t size,
                            const struct sockaddr_in& addr, double now) {
    if (size != sizeof(SessionPresencePacket)) return;
    SessionPresencePacket packet{};
    memcpy(&packet, data, sizeof(packet));
    if (!header_reserved_zero(packet.header) || packet.packet_size != sizeof(packet) ||
        packet.sender_id == 0 ||
        packet.sender_id == g_local_id || packet.reserved != 0 ||
        packet.max_players != kMaxPeers + 1 || packet.player_count > packet.max_players ||
        (packet.flags & ~(kSessionFlagIsHost | kSessionFlagHasWorld | kSessionFlagMember)) != 0 ||
        !fixed_string_zero_padded(packet.slot, sizeof(packet.slot)) ||
        !fixed_string_zero_padded(packet.game_build, sizeof(packet.game_build)) ||
        !fixed_string_zero_padded(packet.mod_version, sizeof(packet.mod_version)) ||
        !menu_lobby::valid(packet.lobby, packet.sender_id)) {
        return;
    }
    if (packet.protocol_version != kSessionProtocolVersion) {
        claim_peer(packet.sender_id, addr, now);
        int index = peer_index_by_id(packet.sender_id);
        if (index >= 0) {
            memset(&g_remote[index], 0, sizeof(g_remote[index]));
            g_remote[index].valid = true;
            g_remote[index].protocol_v3 = false;
            g_remote[index].last_presence = now;
        }
        return;
    }
    bool is_member = (packet.flags & kSessionFlagMember) != 0;
    bool is_host = (packet.flags & kSessionFlagIsHost) != 0;
    bool has_world = (packet.flags & kSessionFlagHasWorld) != 0;
    if (is_member != bytes_nonzero(packet.session_id, sizeof(packet.session_id)) ||
        (is_host && (!is_member || !has_world || packet.host_id != packet.sender_id)) ||
        (has_world && !is_member) ||
        (is_member && (!bytes_nonzero(packet.content_guid, sizeof(packet.content_guid)) ||
                       packet.session_epoch == 0)) ||
        (has_world && packet.slot[0] == '\0')) {
        return;
    }

    PeerState* peer = claim_peer(packet.sender_id, addr, now);
    if (!peer) return;
    int index = peer_index_by_id(packet.sender_id);
    if (index < 0) return;
    RemotePresence& remote = g_remote[index];
    if (remote.valid && remote.protocol_v3 &&
        static_cast<int32_t>(packet.sequence - remote.sequence) <= 0) {
        return;
    }

    bool was_join_accepted = remote.join_accepted;
    uint8_t admitted_session[16];
    memcpy(admitted_session, remote.admitted_session, sizeof(admitted_session));
    uint32_t admitted_epoch = remote.admitted_epoch;
    uint64_t old_nonce = remote.last_join_nonce;
    bool old_cache_valid = remote.cached_reply_valid;
    JoinReplyPacket old_reply = remote.cached_reply;
    memset(&remote, 0, sizeof(remote));
    remote.valid = true;
    remote.protocol_v3 = true;
    remote.sequence = packet.sequence;
    remote.epoch = packet.session_epoch;
    remote.host_id = packet.host_id;
    remote.flags = packet.flags;
    remote.player_count = packet.player_count;
    remote.max_players = packet.max_players;
    memcpy(remote.session_id, packet.session_id, sizeof(remote.session_id));
    memcpy(remote.content_guid, packet.content_guid, sizeof(remote.content_guid));
    remote.world_gen = packet.world_gen;
    memcpy(remote.slot, packet.slot, sizeof(remote.slot));
    memcpy(remote.game_build, packet.game_build, sizeof(remote.game_build));
    memcpy(remote.mod_version, packet.mod_version, sizeof(remote.mod_version));
    remote.last_presence = now;
    remote.lobby = packet.lobby;
    remote.join_accepted = was_join_accepted;
    memcpy(remote.admitted_session, admitted_session, sizeof(remote.admitted_session));
    remote.admitted_epoch = admitted_epoch;
    remote.last_join_nonce = old_nonce;
    remote.cached_reply_valid = old_cache_valid;
    remote.cached_reply = old_reply;

    bool role_changed = false;
    uint32_t changed_host = 0;
    pthread_mutex_lock(&g_session.lock);
    bool local_member = g_session.local_member;
    bool local_same = local_member &&
                      same_session(g_session.session_id, packet.session_id);
    if (local_same && is_host && packet.host_id == packet.sender_id) {
        if (packet.session_epoch > g_session.epoch) {
            g_session.epoch = packet.session_epoch;
            g_session.host_id = packet.host_id;
            g_session.last_host_presence = now;
            g_session.election_started = 0.0;
            if (g_session.local_host && packet.host_id != g_local_id) {
                g_session.local_host = false;
                g_session.presence_dirty = true;
                role_changed = true;
                changed_host = packet.host_id;
            }
            g_session.state = g_session.local_host ? kSessionHost : kSessionGuest;
            snprintf(g_session.detail, sizeof(g_session.detail), "%s",
                     g_session.local_host ? "host" : "host presence received");
        } else if (packet.session_epoch == g_session.epoch &&
                   (g_session.host_id == 0 || packet.sender_id <= g_session.host_id)) {
            bool adopts = g_session.host_id != packet.sender_id;
            bool this_wins = g_session.local_host && g_local_id < packet.sender_id;
            if (adopts && !this_wins) g_session.host_id = packet.sender_id;
            g_session.last_host_presence = now;
            g_session.election_started = 0.0;
            if (g_session.local_host && !this_wins && packet.sender_id < g_local_id) {
                g_session.local_host = false;
                g_session.host_id = packet.sender_id;
                g_session.state = kSessionGuest;
                g_session.presence_dirty = true;
                role_changed = true;
                changed_host = packet.sender_id;
            } else if (!g_session.local_host && g_session.host_id == packet.sender_id) {
                g_session.state = kSessionGuest;
            }
        }
    }
    pthread_mutex_unlock(&g_session.lock);

    if (role_changed) net_note_session_role(false, changed_host);
}

void handle_join_request_locked(const uint8_t* data, size_t size,
                                const struct sockaddr_in& addr) {
    if (size != sizeof(JoinRequestPacket)) return;
    JoinRequestPacket request{};
    memcpy(&request, data, sizeof(request));
    if (!header_reserved_zero(request.header) || request.packet_size != sizeof(request) ||
        request.protocol_version != kSessionProtocolVersion ||
        request.sender_id == 0 || request.sender_id == g_local_id ||
        request.target_host_id != g_local_id || request.request_nonce == 0) {
        return;
    }
    PeerState* peer = claim_peer(request.sender_id, addr, monotonic_seconds());
    if (!peer) return;
    int index = peer_index_by_id(request.sender_id);
    if (index < 0) return;
    RemotePresence& remote = g_remote[index];
    if (remote.cached_reply_valid && remote.last_join_nonce == request.request_nonce) {
        send_join_reply(remote.cached_reply, addr);
        return;
    }

    SessionJoinStatus status = kJoinAccepted;
    uint8_t current_session[16]{};
    uint32_t current_epoch = 0;
    uint8_t current_guid[16]{};
    char current_slot[24]{};
    bool host_available = false;
    bool lobby_allowed = true;
    pthread_mutex_lock(&g_session.lock);
    host_available = g_session.active && g_session.local_host && g_session.local_has_world &&
                     g_session.local_member;
    const auto& lobby = g_lobby.presence;
    if (lobby.room && lobby.host == g_local_id) {
        lobby_allowed = menu_lobby::can_join_world(lobby, remote.lobby, request.sender_id);
    }
    current_epoch = g_session.epoch;
    memcpy(current_session, g_session.session_id, sizeof(current_session));
    memcpy(current_guid, g_session.content_guid, sizeof(current_guid));
    snprintf(current_slot, sizeof(current_slot), "%s", g_session.slot);
    pthread_mutex_unlock(&g_session.lock);
    pthread_mutex_lock(&g_offer_lock);
    bool offer_available = g_offer_snapshot && g_offer_snapshot->valid;
    pthread_mutex_unlock(&g_offer_lock);
    if (!offer_available && host_available)
        offer_available = world_disk_ready(current_slot);

    if (!remote.valid || !remote.protocol_v3) {
        status = kJoinProtocolMismatch;
    } else if (strcmp(remote.game_build, kGameBuild) != 0) {
        status = kJoinGameMismatch;
    } else if (strcmp(remote.mod_version, kModVersion) != 0) {
        status = kJoinModMismatch;
    } else if (!host_available || !offer_available) {
        status = kJoinWorldUnavailable;
    } else if (!same_session(request.session_id, current_session) ||
               request.session_epoch != current_epoch) {
        status = kJoinStaleSession;
    } else if (!lobby_allowed) {
        status = kJoinBusy;
    } else if (remote.flags & kSessionFlagHasWorld) {
        status = kJoinGuestInGame;
    } else {
        size_t members = 1;
        for (size_t i = 0; i < kMaxPeers; ++i) {
            if (g_peers[i].active && join_grant_matches(g_remote[i], current_session, current_epoch)) {
                ++members;
            }
        }
        if (!join_grant_matches(remote, current_session, current_epoch)) ++members;
        if (members > kMaxPeers + 1) status = kJoinFull;
    }

    WorldGuest* reserved_guest = nullptr;
    if (status == kJoinAccepted) {
        reserved_guest = claim_guest(request.sender_id, addr);
        if (!reserved_guest) status = kJoinBusy;
    }

    JoinReplyPacket reply{};
    reply.header.magic = kMagic;
    reply.header.type = kPacketJoinReply;
    reply.protocol_version = kSessionProtocolVersion;
    reply.packet_size = sizeof(reply);
    reply.sender_id = g_local_id;
    reply.recipient_id = request.sender_id;
    reply.session_epoch = current_epoch;
    memcpy(reply.session_id, request.session_id, sizeof(reply.session_id));
    reply.request_nonce = request.request_nonce;
    reply.status = static_cast<uint8_t>(status);
    reply.reason = static_cast<uint8_t>(status);
    remote.last_join_nonce = request.request_nonce;
    remote.cached_reply = reply;
    remote.cached_reply_valid = true;
    if (status == kJoinAccepted) {
        remote.join_accepted = true;
        memcpy(remote.admitted_session, current_session, sizeof(remote.admitted_session));
        remote.admitted_epoch = current_epoch;
        remote.flags |= kSessionFlagMember;
        remote.flags &= ~kSessionFlagHasWorld;
        remote.host_id = g_local_id;
        remote.epoch = current_epoch;
        memcpy(remote.session_id, current_session, sizeof(remote.session_id));
        memcpy(remote.content_guid, current_guid, sizeof(remote.content_guid));
        snprintf(remote.slot, sizeof(remote.slot), "%s", current_slot);
        pthread_mutex_lock(&g_session.lock);
        g_session.presence_dirty = true;
        pthread_mutex_unlock(&g_session.lock);
        LOG_INFO("session: accepted JOIN from %08x nonce=%llu",
                 request.sender_id, static_cast<unsigned long long>(request.request_nonce));
        push_world_notice(WorldNotice::GuestFound);
    } else {
        if (reserved_guest) release_guest(reserved_guest);
        LOG_WARN("session: JOIN from %08x refused status=%u (host_available=%d "
                 "offer_available=%d epoch=%u)",
                 request.sender_id, static_cast<unsigned>(status), host_available ? 1 : 0,
                 offer_available ? 1 : 0, current_epoch);
    }
    send_join_reply(reply, addr);
}

void handle_join_reply_locked(const uint8_t* data, size_t size,
                              const struct sockaddr_in& addr) {
    if (size != sizeof(JoinReplyPacket)) return;
    JoinReplyPacket reply{};
    memcpy(&reply, data, sizeof(reply));
    if (!header_reserved_zero(reply.header) || reply.packet_size != sizeof(reply) ||
        reply.protocol_version != kSessionProtocolVersion ||
        reply.recipient_id != g_local_id || reply.status > kJoinWorldUnavailable ||
        reply.reason > kJoinWorldUnavailable || reply.status != reply.reason ||
        reply.reserved[0] || reply.reserved[1] ||
        (reply.status == kJoinAccepted &&
         (reply.session_epoch == 0 || !bytes_nonzero(reply.session_id, sizeof(reply.session_id))))) {
        return;
    }
    int peer_index = peer_index_by_id(reply.sender_id);
    if (peer_index < 0 ||
        g_peers[peer_index].raw.sin_addr.s_addr != addr.sin_addr.s_addr ||
        g_peers[peer_index].raw.sin_port != addr.sin_port) {
        return;
    }
    pthread_mutex_lock(&g_session.lock);
    bool matches = g_session.selected && g_session.join_request_pending &&
                   g_session.selected_host == reply.sender_id &&
                   g_session.join_nonce == reply.request_nonce &&
                   same_session(g_session.selected_session, reply.session_id);
    if (!matches) {
        pthread_mutex_unlock(&g_session.lock);
        return;
    }
    g_session.join_request_pending = false;
    if (reply.status == kJoinAccepted) {
        uint8_t prior_guid[16];
        memcpy(prior_guid, g_session.content_guid, sizeof(prior_guid));
        bool prior_guid_valid = g_session.content_guid_valid;
        uint32_t prior_gen_seen = g_session.host_world_gen_seen;
        g_session.active = true;
        g_session.local_member = true;
        g_session.local_host = false;
        g_session.local_has_world = false;
        g_session.epoch = reply.session_epoch;
        g_session.host_id = reply.sender_id;
        memcpy(g_session.session_id, reply.session_id, sizeof(g_session.session_id));
        memcpy(g_session.content_guid, g_session.selected_guid,
               sizeof(g_session.content_guid));
        g_session.content_guid_valid = bytes_nonzero(g_session.selected_guid, 16);
        snprintf(g_session.slot, sizeof(g_session.slot), "%s", g_session.selected_slot);
        g_session.join_accepted = true;
        g_session.last_host_presence = monotonic_seconds();
        g_session.world_request_last = 0.0;
        g_session.host_world_gen_seen = 0;
        g_session.world_refresh_pending = false;
        if (g_session.resume_host_slot && g_session.world_active && prior_guid_valid &&
            same_content(prior_guid, g_session.selected_guid)) {
            g_session.local_has_world = true;
            g_session.resume_host_slot = false;
            g_session.host_world_gen_seen = prior_gen_seen;
            g_session.presence_dirty = true;
            session_set_state_locked(kSessionGuest, kJoinAccepted,
                                     "resumed host-received world adopted into session");
            LOG_INFO("session: adopted the live host-received world "
                     "(gen seen %u); pose/event sync enabled",
                     prior_gen_seen);
        } else {
            session_set_state_locked(kSessionTransferring, kJoinAccepted,
                                     "accepted; requesting world");
        }
    } else {
        g_session.reason = static_cast<SessionJoinStatus>(reply.reason);
        char message[64];
        snprintf(message, sizeof(message), "join refused (reason %u)", reply.reason);
        session_set_state_locked(kSessionFailed, g_session.reason, message);
        g_session.selected = false;
        double cooldown = (reply.reason == kJoinProtocolMismatch ||
                           reply.reason == kJoinGameMismatch || reply.reason == kJoinModMismatch)
                              ? 60.0
                              : 10.0;
        g_session.join_retry_after = monotonic_seconds() + cooldown;
    }
    bool role_changed = (reply.status == kJoinAccepted);
    uint32_t role_host = reply.sender_id;
    pthread_mutex_unlock(&g_session.lock);
    if (role_changed) net_note_session_role(false, role_host);
}

void handle_session_leave_locked(const uint8_t* data, size_t size,
                                 const struct sockaddr_in& addr) {
    if (size != sizeof(SessionLeavePacket)) return;
    SessionLeavePacket packet{};
    memcpy(&packet, data, sizeof(packet));
    if (!header_reserved_zero(packet.header) || packet.packet_size != sizeof(packet) ||
        packet.protocol_version != kSessionProtocolVersion ||
        packet.sender_id == g_local_id || packet.host_id != g_local_id) {
        return;
    }
    int index = peer_index_by_id(packet.sender_id);
    if (index < 0 || !g_remote[index].join_accepted) return;
    if (g_peers[index].raw.sin_addr.s_addr != addr.sin_addr.s_addr ||
        g_peers[index].raw.sin_port != addr.sin_port) {
        return;
    }
    bool matches = false;
    pthread_mutex_lock(&g_session.lock);
    matches = g_session.local_host && packet.session_epoch == g_session.epoch &&
              same_session(packet.session_id, g_session.session_id);
    pthread_mutex_unlock(&g_session.lock);
    if (!matches || !same_session(packet.session_id, g_remote[index].session_id)) return;
    g_remote[index].join_accepted = false;
    g_remote[index].flags &= ~kSessionFlagMember;
    WorldGuest* guest = find_guest(packet.sender_id);
    if (guest) release_guest(guest);
    pthread_mutex_lock(&g_session.lock);
    g_session.presence_dirty = true;
    pthread_mutex_unlock(&g_session.lock);
    LOG_INFO("session: peer %08x left", packet.sender_id);
}

void handle_packet(const uint8_t* data, size_t size, const struct sockaddr_in& addr,
                   double now) {
    if (size < sizeof(PacketHeader)) return;

    PacketHeader header{};
    memcpy(&header, data, sizeof(header));
    if (header.magic != kMagic) return;

    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);

    if (header.type == kPacketHello) {
        g_rx_hello++;
    } else if (header.type == kPacketState) {
        g_rx_state++;
    } else {
        g_rx_other++;
    }
    g_rx_bytes += size;

    if (header.type == kPacketHello && size >= sizeof(HelloPacket)) {
        HelloPacket packet{};
        memcpy(&packet, data, sizeof(packet));
        if (packet.id != g_local_id) claim_peer(packet.id, addr, now);
        pthread_mutex_unlock(&g_peers_lock);
        return;
    }

    if (header.type == kPacketSessionPresence) {
        handle_presence_locked(data, size, addr, now);
        pthread_mutex_unlock(&g_peers_lock);
        return;
    }
    if (header.type == kPacketJoinRequest) {
        handle_join_request_locked(data, size, addr);
        pthread_mutex_unlock(&g_peers_lock);
        return;
    }
    if (header.type == kPacketJoinReply) {
        handle_join_reply_locked(data, size, addr);
        pthread_mutex_unlock(&g_peers_lock);
        return;
    }
    if (header.type == kPacketSessionLeave) {
        handle_session_leave_locked(data, size, addr);
        pthread_mutex_unlock(&g_peers_lock);
        return;
    }

    if (header.type >= kPacketWorldRequest && header.type <= kPacketWorldRefuse) {
        pthread_mutex_unlock(&g_peers_lock);
        handle_world_packet(data, size, addr, now);
        pthread_mutex_lock(&g_peers_lock);
    }

    if (header.type == kPacketWorldEvent || header.type == kPacketWorldEventAck ||
        header.type == kPacketWorldEventStatus) {
        pthread_mutex_unlock(&g_peers_lock);
        handle_event_packet(data, size, addr);
        pthread_mutex_lock(&g_peers_lock);
    }

#if defined(SNMOD_BASE_GEOMETRY_CAPTURE)
    if (header.type == kPacketCreatureProbe) {
        pthread_mutex_unlock(&g_peers_lock);
        creature_motion_handle_packet(data,size,addr);
        pthread_mutex_lock(&g_peers_lock);
    }
    if (header.type == kPacketGeometryFragment || header.type == kPacketGeometryAck) {
        pthread_mutex_unlock(&g_peers_lock);
        geometry_handle_packet(data, size, addr, now);
        pthread_mutex_lock(&g_peers_lock);
    }
#endif

    if (header.type == kPacketTime && size >= sizeof(TimePacket)) {
        TimePacket packet{};
        memcpy(&packet, data, sizeof(packet));
        int sender_index = -1;
        for (size_t i = 0; i < kMaxPeers; ++i) {
            if (g_peers[i].active &&
                g_peers[i].raw.sin_addr.s_addr == addr.sin_addr.s_addr &&
                g_peers[i].raw.sin_port == addr.sin_port) {
                sender_index = static_cast<int>(i);
                break;
            }
        }
        bool from_host = false;
        if (sender_index >= 0) {
            const RemotePresence& remote = g_remote[sender_index];
            pthread_mutex_lock(&g_session.lock);
            from_host = g_session.local_member && g_session.local_has_world &&
                        !g_session.local_host && remote.valid && remote.protocol_v3 &&
                        (remote.flags & (kSessionFlagIsHost | kSessionFlagHasWorld |
                                         kSessionFlagMember)) ==
                            (kSessionFlagIsHost | kSessionFlagHasWorld |
                             kSessionFlagMember) &&
                        remote.host_id == g_session.host_id &&
                        remote.epoch == g_session.epoch &&
                        now - remote.last_presence <= kPeerTimeout &&
                        same_session(remote.session_id, g_session.session_id);
            pthread_mutex_unlock(&g_session.lock);
        }
        if (!from_host || !isfinite(packet.time_passed) || !isfinite(packet.rate)) {
            pthread_mutex_unlock(&g_peers_lock);
            return;
        }
        pthread_mutex_lock(&g_time_lock);
        g_host_time = packet.time_passed;
        g_host_time_at = now;
        g_host_rate = packet.rate > 0.0 ? packet.rate : 0.0;
        g_host_time_valid = true;
        pthread_mutex_unlock(&g_time_lock);
        pthread_mutex_unlock(&g_peers_lock);
        return;
    }

    if (header.type == kPacketState && size >= sizeof(StatePacket)) {
        StatePacket packet{};
        memcpy(&packet, data, sizeof(packet));
        if (packet.id == g_local_id) {
            pthread_mutex_unlock(&g_peers_lock);
            return;
        }

        PeerState* peer = claim_peer(packet.id, addr, now);
        if (peer) {
            int peer_index = peer_index_by_id(packet.id);
            if (peer_index < 0) {
                pthread_mutex_unlock(&g_peers_lock);
                return;
            }
            PoseStreamStats& stream = g_pose_stream[peer_index];
            ++stream.rx_seen;
            stream.last_rx = now;
            const char* blocked = session_peer_block_reason_locked(peer_index, true);
            if (blocked) {
                ++stream.rx_blocked;
                stream.last_rx_block = blocked;
                pthread_mutex_unlock(&g_peers_lock);
                return;
            }
            peer->last_seen = now;
            bool fresh = !peer->seq_valid ||
                         static_cast<int32_t>(packet.sequence - peer->sequence) > 0;
            if (!fresh) {
                ++stream.rx_stale;
                pthread_mutex_unlock(&g_peers_lock);
                return;
            }
            ++stream.rx_applied;
            stream.last_applied = now;
            peer->pose_received_at = now;
            peer->sequence = packet.sequence;
            peer->seq_valid = true;
            peer->x = packet.x;
            peer->y = packet.y;
            peer->z = packet.z;
            peer->yaw = packet.yaw;
            peer->pitch = packet.pitch;
            peer->view_yaw = packet.view_yaw;
            peer->flags = packet.flags;
            int float_count = packet.anim_float_count;
            if (float_count > kNetAnimFloats) float_count = kNetAnimFloats;
            peer->anim_float_count = float_count;
            for (int i = 0; i < float_count; i++) {
                peer->anim_floats[i] = packet.anim_floats[i];
            }
            peer->anim_underwater = packet.anim_underwater;
            peer->anim_cinematics = packet.anim_cinematics;
            peer->held_tech = packet.held_tech;
            peer->suit_tech = packet.suit_tech;
            peer->fins_tech = packet.fins_tech;
            peer->head_tech = packet.head_tech;
            memcpy(peer->environment_id,packet.environment_id,sizeof(peer->environment_id));
            peer->held_rotation={0,0,0,1};
            peer->held_rotation_valid=packet.held_tech && packet.held_rotation_valid==1 &&
                held_rotation_normalize(packet.held_rotation,&peer->held_rotation);
            peer->flags&=~kFlagHeldWorldPose;
            peer->held_offset={};
            if (packet.held_tech==751 && peer->held_rotation_valid &&
                (packet.flags&kFlagHeldWorldPose) && held_offset_valid(packet.held_offset)) {
                peer->flags|=kFlagHeldWorldPose;
                peer->held_offset=packet.held_offset;
            }
        }
    }

    if (header.type == kPacketVehicle && size == sizeof(VehiclePacket)) {
        VehiclePacket packet{};
        memcpy(&packet, data, sizeof(packet));
        if (packet.id != g_local_id &&
            memchr(packet.classId, '\0', sizeof(packet.classId)) &&
            memchr(packet.object_id, '\0', sizeof(packet.object_id)) &&
            isfinite(packet.x) && isfinite(packet.y) && isfinite(packet.z) &&
            isfinite(packet.yaw) && isfinite(packet.pitch) && isfinite(packet.roll)) {
            int peer_index = peer_index_by_id(packet.id);
            if (peer_index < 0 ||
                !session_peer_eligible_locked(static_cast<size_t>(peer_index), true)) {
                pthread_mutex_unlock(&g_peers_lock);
                return;
            }
            int slot = -1;
            int oldest = -1;
            for (size_t i = 0; i < kMaxVehicles; i++) {
                if (g_vehicles[i].active && g_vehicles[i].pilot == packet.id &&
                    memcmp(g_vehicles[i].guid, packet.guid, 16) == 0) {
                    slot = static_cast<int>(i);
                    break;
                }
                if (!g_vehicles[i].active) {
                    if (slot < 0) slot = static_cast<int>(i);
                } else if (oldest < 0 || g_vehicles[i].updated < g_vehicles[oldest].updated) {
                    oldest = static_cast<int>(i);
                }
            }
            if (slot < 0) slot = oldest;
            if (slot >= 0) {
                bool is_new = !g_vehicles[slot].active ||
                              g_vehicles[slot].pilot != packet.id ||
                              memcmp(g_vehicles[slot].guid, packet.guid, 16) != 0;
                bool fresh =
                    is_new || !g_vehicles[slot].seq_valid ||
                    static_cast<int32_t>(packet.sequence - g_vehicles[slot].sequence) > 0;
                if (fresh) {
                    g_vehicles[slot].pilot = packet.id;
                    memcpy(g_vehicles[slot].guid, packet.guid, sizeof(g_vehicles[slot].guid));
                    memcpy(g_vehicles[slot].classId, packet.classId,
                           sizeof(g_vehicles[slot].classId));
                    memcpy(g_vehicles[slot].object_id, packet.object_id, sizeof(packet.object_id));
                    g_vehicles[slot].x = packet.x;
                    g_vehicles[slot].y = packet.y;
                    g_vehicles[slot].z = packet.z;
                    g_vehicles[slot].yaw = packet.yaw;
                    g_vehicles[slot].pitch = packet.pitch;
                    g_vehicles[slot].roll = packet.roll;
                    g_vehicles[slot].sequence = packet.sequence;
                    g_vehicles[slot].seq_valid = true;
                    g_vehicles[slot].updated = now;
                    g_vehicles[slot].active = true;
                }
            }
        }
    }

    pthread_mutex_unlock(&g_peers_lock);
}

void drop_stale_peers(double now) {
    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxPeers; i++) {
        if (!g_peers[i].active) continue;
        if (now - g_peers[i].last_seen <= kPeerTimeout) continue;
        LOG_INFO("peer %08x (%s:%u) timed out", g_peers[i].id, g_peers[i].address,
                 g_peers[i].port);
        memset(&g_remote[i], 0, sizeof(g_remote[i]));
        WorldGuest* guest = find_guest(g_peers[i].id);
        if (guest) release_guest(guest);
        memset(&g_peers[i], 0, sizeof(g_peers[i]));
    }
    pthread_mutex_unlock(&g_peers_lock);
}

void session_auto_join_tick(double now) {
    pthread_mutex_lock(&g_session.lock);
    bool resume_host_slot = g_session.resume_host_slot;
    char resume_slot[sizeof(g_session.slot)]{};
    uint8_t resume_guid[sizeof(g_session.content_guid)]{};
    if (resume_host_slot) {
        snprintf(resume_slot, sizeof(resume_slot), "%s", g_session.slot);
        memcpy(resume_guid, g_session.content_guid, sizeof(resume_guid));
    }
    bool eligible = !g_lobby.open && g_session.launch_role!=kLaunchHost && !g_session.explicit_leave &&
                    !g_session.active && !g_session.local_member && !g_session.selected &&
                    !g_session.join_request_pending && !g_session.join_accepted &&
                    !g_session.local_has_world && !g_session.local_host &&
                    (!g_session.world_active || resume_host_slot) &&
                    now >= g_session.leave_cooldown_until &&
                    now >= g_session.join_retry_after;
    pthread_mutex_unlock(&g_session.lock);
    if (!eligible) return;

    uint32_t best_host = 0;
    uint32_t best_epoch = 0;
    uint8_t best_session[16]{};
    uint8_t best_guid[16]{};
    char best_slot[24]{};
    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxPeers; ++i) {
        const RemotePresence& remote = g_remote[i];
        if (!g_peers[i].active || !remote.valid || !remote.protocol_v3 ||
            now - remote.last_presence > kPeerTimeout ||
            !(remote.flags & kSessionFlagIsHost) || remote.lobby.room ||
            !bytes_nonzero(remote.session_id, sizeof(remote.session_id)) ||
            !bytes_nonzero(remote.content_guid, sizeof(remote.content_guid)) ||
            strcmp(remote.game_build, kGameBuild) != 0 ||
            strcmp(remote.mod_version, kModVersion) != 0) {
            continue;
        }
        if (resume_host_slot &&
            (strcmp(remote.slot, resume_slot) != 0 ||
             !same_content(remote.content_guid, resume_guid))) {
            continue;
        }
        if (best_host == 0 || g_peers[i].id < best_host) {
            best_host = g_peers[i].id;
            best_epoch = remote.epoch;
            memcpy(best_session, remote.session_id, sizeof(best_session));
            memcpy(best_guid, remote.content_guid, sizeof(best_guid));
            snprintf(best_slot, sizeof(best_slot), "%s", remote.slot);
        }
    }
    pthread_mutex_unlock(&g_peers_lock);
    if (best_host == 0) return;

    uint64_t nonce = 0;
    random_bytes(reinterpret_cast<uint8_t*>(&nonce), sizeof(nonce));
    if (nonce == 0) {
        nonce = (static_cast<uint64_t>(now * 1000000.0) << 16) | g_local_id;
    }
    pthread_mutex_lock(&g_session.lock);
    if (!g_session.active && !g_session.local_member && !g_session.selected &&
        !g_session.join_request_pending && !g_session.join_accepted &&
        !g_lobby.open && g_session.launch_role!=kLaunchHost && !g_session.explicit_leave &&
        !g_session.local_has_world && !g_session.local_host &&
        (!g_session.world_active || g_session.resume_host_slot) &&
        now >= g_session.leave_cooldown_until && now >= g_session.join_retry_after) {
        g_session.selected = true;
        g_session.selected_host = best_host;
        g_session.selected_epoch = best_epoch;
        memcpy(g_session.selected_session, best_session, sizeof(g_session.selected_session));
        memcpy(g_session.selected_guid, best_guid, sizeof(g_session.selected_guid));
        snprintf(g_session.selected_slot, sizeof(g_session.selected_slot), "%s", best_slot);
        g_session.join_nonce = nonce;
        g_session.join_request_pending = true;
        g_session.join_accepted = false;
        g_session.last_join_send = 0.0;
        g_session.join_started = now;
        g_session.reason = kJoinAccepted;
        session_set_state_locked(kSessionJoinPending, kJoinAccepted, "auto-join visible host");
        push_world_notice(WorldNotice::HostFound);
        LOG_INFO("session: auto-joining legacy host %08x",
                 best_host);
    }
    pthread_mutex_unlock(&g_session.lock);
}

void detect_host_world_refresh(double now) {
    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);
    pthread_mutex_lock(&g_session.lock);
    const uint32_t host = g_session.host_id;
    uint32_t generation = 0;
    if (!g_session.explicit_leave && g_session.active && g_session.local_member &&
        !g_session.local_host && g_session.local_has_world && g_session.join_accepted && host) {
        const int index = peer_index_by_id(host);
        if (index >= 0 && g_remote[index].valid && g_remote[index].protocol_v3 &&
            now - g_remote[index].last_presence <= kPeerTimeout) {
            generation = g_remote[index].world_gen;
        }
    }
    pthread_mutex_unlock(&g_peers_lock);

    if (generation > g_session.host_world_gen_seen && !g_session.world_refresh_pending) {
        g_session.world_refresh_pending = true;
        session_set_state_locked(kSessionGuest, kJoinAccepted,
                                 "host published a newer world; exit to menu to receive it");
        LOG_WARN("world: host %08x published a newer world (gen %u > %u); exit to "
                 "the menu and re-enter to receive it",
                 host, generation, g_session.host_world_gen_seen);
    }
    pthread_mutex_unlock(&g_session.lock);
}

void process_session_tick(double now) {
    detect_host_world_refresh(now);
    bool send_join = false;
    bool send_world_request = false;
    bool do_leave = false;
    uint32_t target_host = 0;
    uint32_t target_epoch = 0;
    uint8_t target_session[16]{};
    uint64_t nonce = 0;
    bool local_has_world = false;
    bool local_member = false;
    bool local_host = false;
    uint32_t current_host = 0;
    uint8_t current_session[16]{};

    pthread_mutex_lock(&g_session.lock);
    do_leave = g_session.explicit_leave;
    if (do_leave) {
        g_session.explicit_leave = false;
        target_host = g_session.host_id;
        target_epoch = g_session.epoch;
        memcpy(target_session, g_session.session_id, sizeof(target_session));
        g_session.active = false;
        g_session.local_member = false;
        g_session.local_host = false;
        g_session.join_accepted = false;
        g_session.selected = false;
        g_session.join_request_pending = false;
        memset(g_session.session_id, 0, sizeof(g_session.session_id));
        g_session.host_id = 0;
        g_session.presence_dirty = true;
        const bool role_reset=g_session.role_reset_pending;
        g_session.role_reset_pending=false;
        g_session.leave_cooldown_until = role_reset ? 0.0 : now + 30.0;
        if (role_reset) {
            g_session.local_has_world=false;g_session.world_active=false;
            g_session.resume_host_slot=false;g_session.content_guid_valid=false;
            g_session.slot[0]=0;g_session.epoch=0;g_session.election_started=0;
            g_session.world_request_last=0;g_session.join_retry_after=0;
        }
        g_session.host_world_gen_seen = 0;
        g_session.world_refresh_pending = false;
        session_set_state_locked(kSessionDiscovering, kJoinAccepted, "left session");
    }
    if (!do_leave && g_session.join_request_pending &&
        now - g_session.last_join_send >= kJoinRetrySeconds) {
        send_join = true;
        target_host = g_session.selected_host;
        target_epoch = g_session.selected_epoch;
        nonce = g_session.join_nonce;
        memcpy(target_session, g_session.selected_session, sizeof(target_session));
        g_session.last_join_send = now;
    }
    local_has_world = g_session.local_has_world;
    local_member = g_session.local_member;
    local_host = g_session.local_host;
    current_host = g_session.host_id;
    memcpy(current_session, g_session.session_id, sizeof(current_session));

    if (!do_leave && g_session.active && local_member && !local_host &&
        !local_has_world && g_session.join_accepted && g_session.world_refresh_pending) {
        WorldHandoffState handoff;
        pthread_mutex_lock(&g_handoff_lock);
        WorldHandoffState prior = g_handoff_state;
        pthread_mutex_unlock(&g_handoff_lock);
        if (prior == kWorldHandoffWritten || prior == kWorldHandoffFailed ||
            prior == kWorldHandoffIdle) {
            g_session.world_refresh_pending = false;
            set_handoff(kWorldHandoffIdle, "", "world exited; fetching refreshed world");
            LOG_INFO("world: fetching the host's newer world after the menu exit");
        }
    }

    if (!do_leave && g_session.active && local_member && !local_host &&
        !local_has_world && g_session.join_accepted) {
        WorldHandoffState handoff;
        pthread_mutex_lock(&g_handoff_lock);
        handoff = g_handoff_state;
        pthread_mutex_unlock(&g_handoff_lock);
        if (handoff == kWorldHandoffWritten) {
            session_set_state_locked(kSessionSlotReady, kJoinAccepted,
                                     "slot ready; load it manually from the menu");
        } else if (handoff == kWorldHandoffFailed) {
            session_set_state_locked(kSessionFailed, g_session.reason,
                                     "world transfer failed; retry remains available");
        } else if (handoff == kWorldHandoffReceiving ||
                   handoff == kWorldHandoffVerified) {
            session_set_state_locked(kSessionTransferring, kJoinAccepted, "receiving world");
        } else if (now - g_session.world_request_last >=
                   (handoff == kWorldHandoffFailed ? kWorldRequestRetryInterval
                                                   : kWorldRequestInterval)) {
            send_world_request = true;
            g_session.world_request_last = now;
        }
    }
    pthread_mutex_unlock(&g_session.lock);

    if (!local_host) {
        for (size_t i = 0; i < kWorldMaxGuests; ++i) {
            if (g_guests[i].active) release_guest(&g_guests[i]);
        }
    }

    if (do_leave) {
        if (target_host && target_host != g_local_id) {
            SessionLeavePacket leave{};
            leave.header.magic = kMagic;
            leave.header.type = kPacketSessionLeave;
            leave.protocol_version = kSessionProtocolVersion;
            leave.packet_size = sizeof(leave);
            leave.sender_id = g_local_id;
            leave.host_id = target_host;
            leave.session_epoch = target_epoch;
            memcpy(leave.session_id, target_session, sizeof(leave.session_id));
            pthread_once(&g_peers_lock_once, init_peers_lock);
            pthread_mutex_lock(&g_peers_lock);
            PeerState* peer = find_peer_by_id(target_host);
            if (peer) send_to(&leave, sizeof(leave), peer->raw);
            pthread_mutex_unlock(&g_peers_lock);
        }
        world_reset_receive();
        net_world_autoload_cancel();
        set_handoff(kWorldHandoffIdle, "", "left session");
        return;
    }

    if (send_join) {
        JoinRequestPacket request{};
        request.header.magic = kMagic;
        request.header.type = kPacketJoinRequest;
        request.protocol_version = kSessionProtocolVersion;
        request.packet_size = sizeof(request);
        request.sender_id = g_local_id;
        request.target_host_id = target_host;
        request.session_epoch = target_epoch;
        memcpy(request.session_id, target_session, sizeof(request.session_id));
        request.request_nonce = nonce;
        pthread_once(&g_peers_lock_once, init_peers_lock);
        pthread_mutex_lock(&g_peers_lock);
        PeerState* peer = find_peer_by_id(target_host);
        if (peer) send_to(&request, sizeof(request), peer->raw);
        pthread_mutex_unlock(&g_peers_lock);
    }

    if (send_world_request) {
        WorldRequestPacket request{};
        request.header.magic = kMagic;
        request.header.type = kPacketWorldRequest;
        request.id = g_local_id;
        pthread_once(&g_peers_lock_once, init_peers_lock);
        pthread_mutex_lock(&g_peers_lock);
        PeerState* peer = find_peer_by_id(current_host);
        if (peer) send_to(&request, sizeof(request), peer->raw);
        pthread_mutex_unlock(&g_peers_lock);
    }

    session_auto_join_tick(now);

    if (!local_member || local_host) return;

    pthread_mutex_lock(&g_session.lock);
    bool host_timed_out = current_host == 0 ||
                          now - g_session.last_host_presence > kPeerTimeout;
    if (!host_timed_out) {
        g_session.election_started = 0.0;
        pthread_mutex_unlock(&g_session.lock);
        return;
    }
    if (g_session.election_started == 0.0) {
        g_session.election_started = now;
        session_set_state_locked(kSessionMigrating, kJoinAccepted,
                                 "host timeout; waiting for roster convergence");
        pthread_mutex_unlock(&g_session.lock);
        return;
    }
    if (now - g_session.election_started < kElectionConvergenceSeconds) {
        pthread_mutex_unlock(&g_session.lock);
        return;
    }
    pthread_mutex_unlock(&g_session.lock);

    uint32_t best_id = 0;
    uint32_t max_epoch = 0;
    pthread_mutex_lock(&g_session.lock);
    max_epoch = g_session.epoch;
    bool local_candidate = g_session.launch_role!=kLaunchGuest &&
                          g_session.local_has_world && g_session.local_member &&
                          g_session.content_guid_valid;
    pthread_mutex_unlock(&g_session.lock);
    if (local_candidate) best_id = g_local_id;
    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxPeers; ++i) {
        const RemotePresence& remote = g_remote[i];
        if (!g_peers[i].active || !remote.valid || !remote.protocol_v3 ||
            now - remote.last_presence > kPeerTimeout ||
            !(remote.flags & kSessionFlagMember) ||
            !(remote.flags & kSessionFlagHasWorld) ||
            !same_session(remote.session_id, current_session)) {
            continue;
        }
        pthread_mutex_lock(&g_session.lock);
        bool guid_matches = g_session.content_guid_valid &&
                            same_content(remote.content_guid, g_session.content_guid);
        pthread_mutex_unlock(&g_session.lock);
        if (!guid_matches) continue;
        if (remote.epoch > max_epoch) max_epoch = remote.epoch;
        if (best_id == 0 || g_peers[i].id < best_id) best_id = g_peers[i].id;
    }
    pthread_mutex_unlock(&g_peers_lock);

    if (best_id == 0) {
        pthread_mutex_lock(&g_session.lock);
        if (!g_session.local_has_world) {
            g_session.active = false;
            g_session.local_member = false;
            g_session.join_accepted = false;
            g_session.selected = false;
            g_session.join_request_pending = false;
            memset(g_session.session_id, 0, sizeof(g_session.session_id));
            g_session.host_id = 0;
            g_session.presence_dirty = true;
            g_session.election_started = 0.0;
            session_set_state_locked(kSessionDiscovering, kJoinAccepted,
                                     "session died with no successor; rediscovering");
            LOG_INFO("session: abandoned dead session, rediscovering");
        } else {
            session_set_state_locked(kSessionWaitingForWorld, kJoinAccepted,
                                     "no session member currently has the world loaded");
        }
        pthread_mutex_unlock(&g_session.lock);
        return;
    }
    if (best_id == g_local_id) {
        pthread_mutex_lock(&g_session.lock);
        if (g_session.active && g_session.local_member && g_session.local_has_world &&
            same_session(g_session.session_id, current_session)) {
            g_session.epoch = max_epoch + 1;
            if (g_session.epoch == 0) g_session.epoch = 1;
            g_session.host_id = g_local_id;
            bool changed = !g_session.local_host;
            g_session.local_host = true;
            g_session.last_host_presence = now;
            g_session.election_started = 0.0;
            session_set_state_locked(kSessionHost, kJoinAccepted, "elected host");
            g_session.presence_dirty = true;
            pthread_mutex_unlock(&g_session.lock);
            LOG_INFO("session: elected local host id=%08x epoch=%u", g_local_id, max_epoch + 1);
            if (changed) net_note_session_role(true, g_local_id);
            return;
        }
        pthread_mutex_unlock(&g_session.lock);
    }
}

void drop_stale_vehicles(double now) {
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxVehicles; i++) {
        if (!g_vehicles[i].active) continue;
        if (now - g_vehicles[i].updated <= kVehicleTimeout) continue;
        memset(&g_vehicles[i], 0, sizeof(g_vehicles[i]));
    }
    pthread_mutex_unlock(&g_peers_lock);
}

struct LanAddress {
    in_addr address;
    in_addr mask;
};

WorldNotice check_guest_discovery(double now) {
    using namespace connection_check;
    LanAddress addresses[16]{};
    size_t address_count = 0;
    bool tunnel = false;
    struct ifaddrs* interfaces = nullptr;
    if (getifaddrs(&interfaces) == 0) {
        for (const auto* it = interfaces; it; it = it->ifa_next) {
            if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET ||
                !(it->ifa_flags & IFF_UP) || (it->ifa_flags & IFF_LOOPBACK)) continue;
            const char* name = it->ifa_name;
            if (!strncmp(name, "tun", 3) || !strncmp(name, "tap", 3) ||
                !strncmp(name, "wg", 2) || !strncmp(name, "ipsec", 5)) {
                tunnel = true;
                continue;
            }
            if (is_cellular_interface(name) || !(it->ifa_flags & IFF_BROADCAST) ||
                !it->ifa_netmask || address_count == sizeof(addresses) / sizeof(addresses[0]))
                continue;
            const auto address = reinterpret_cast<const sockaddr_in*>(it->ifa_addr)->sin_addr;
            const auto mask = reinterpret_cast<const sockaddr_in*>(it->ifa_netmask)->sin_addr;
            if (!address.s_addr || !mask.s_addr) continue;
            addresses[address_count++] = {address, mask};
            char ip[INET_ADDRSTRLEN]{}, mask_text[INET_ADDRSTRLEN]{};
            inet_ntop(AF_INET, &address, ip, sizeof(ip));
            inet_ntop(AF_INET, &mask, mask_text, sizeof(mask_text));
            LOG_INFO("connection check: local %s IPv4=%s mask=%s", name, ip, mask_text);
        }
        freeifaddrs(interfaces);
    }

    VisiblePeers visible{};
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxPeers; ++i) {
        const auto& peer = g_peers[i];
        const auto& remote = g_remote[i];
        if (!peer.active || now - peer.last_seen > kPeerTimeout) continue;
        const bool presence = remote.valid && now - remote.last_presence <= kPeerTimeout;
        const bool host = presence && remote.protocol_v3 && (remote.flags & kSessionFlagIsHost);
        const bool incompatible = presence &&
            (!remote.protocol_v3 || strcmp(remote.game_build, kGameBuild) ||
             strcmp(remote.mod_version, kModVersion));
        bool on_lan = false;
        for (size_t j = 0; j < address_count; ++j) {
            const auto& lan = addresses[j];
            if (same_subnet(lan.address.s_addr, lan.mask.s_addr, peer.raw.sin_addr.s_addr)) {
                on_lan = true;
                break;
            }
        }
        ++visible.total;
        visible.hosts += host;
        visible.incompatible += incompatible;
        visible.compatible_hosts += host && !incompatible;
        visible.same_subnet_hosts += host && !incompatible && on_lan;
        visible.same_subnet_peers += on_lan;
        LOG_INFO("connection check: peer=%08x IPv4=%s host=%d incompatible=%d same_subnet=%d",
                 peer.id, peer.address, host, incompatible, on_lan);
    }
    pthread_mutex_unlock(&g_peers_lock);
    LOG_INFO("connection check: visible=%u hosts=%u lan_interfaces=%zu tunnel_interface=%d",
             visible.total, visible.hosts, address_count, tunnel);
    switch (diagnose(address_count != 0, visible)) {
        case Discovery::NoLanAddress: return WorldNotice::GuestNoLan;
        case Discovery::NoPeers: return WorldNotice::GuestNoPeers;
        case Discovery::OtherSubnet: return WorldNotice::GuestOtherSubnet;
        case Discovery::IncompatibleHost: return WorldNotice::GuestIncompatible;
        case Discovery::HostNotReady: return WorldNotice::GuestNoHostWorld;
        case Discovery::JoinUnanswered: return WorldNotice::GuestJoinUnanswered;
    }
    return WorldNotice::GuestJoinUnanswered;
}

void connection_check_tick(double now) {
    using namespace connection_check;
    static Wait wait;
    static uint8_t host_session[16]{};
    Stage stage = Stage::Idle;
    uint64_t progress = 0;
    bool host_waiting = false;
    uint8_t current_session[16]{};
    pthread_mutex_lock(&g_session.lock);
    const auto state = g_session.state;
    const auto reason = g_session.reason;
    const uint32_t host_id = g_session.host_id;
    const bool guest = g_session.launch_role != kLaunchHost && !g_session.local_host &&
        !g_session.local_has_world &&
        (g_session.launch_role == kLaunchGuest || g_session.selected || g_session.join_accepted) &&
        !g_session.explicit_leave && now >= g_session.leave_cooldown_until;
    if (guest && g_session.join_accepted) {
        pthread_mutex_lock(&g_handoff_lock);
        const auto handoff = g_handoff_state;
        pthread_mutex_unlock(&g_handoff_lock);
        stage = handoff == kWorldHandoffWritten ? Stage::GuestLoad : Stage::GuestTransfer;
        progress = uint64_t(host_id) << 32;
        if (stage == Stage::GuestTransfer && g_connection_progress_host == host_id)
            progress |= g_connection_received_chunks;
    } else if (guest && !g_session.world_active) {
        stage = Stage::GuestDiscovery;
    } else if (g_session.local_host && g_session.local_has_world && g_session.local_member) {
        host_waiting = true;
        memcpy(current_session, g_session.session_id, sizeof(current_session));
    }
    pthread_mutex_unlock(&g_session.lock);

    if (host_waiting) {
        stage = Stage::HostWaiting;
        if (!same_session(host_session, current_session)) {
            memcpy(host_session, current_session, sizeof(host_session));
            wait = {};
        }
        pthread_mutex_lock(&g_peers_lock);
        for (size_t i = 0; i < kMaxPeers; ++i) {
            if (g_peers[i].active && now - g_peers[i].last_seen <= kPeerTimeout &&
                g_remote[i].join_accepted &&
                same_session(g_remote[i].admitted_session, current_session)) {
                stage = Stage::Idle;
                break;
            }
        }
        pthread_mutex_unlock(&g_peers_lock);
    }
    if (!wait.update(stage, progress, now)) return;

    WorldNotice notice;
    switch (stage) {
        case Stage::GuestDiscovery: notice = check_guest_discovery(now); break;
        case Stage::GuestTransfer: notice = WorldNotice::GuestTransferStalled; break;
        case Stage::GuestLoad: notice = WorldNotice::GuestLoadStalled; break;
        case Stage::HostWaiting: notice = WorldNotice::HostNoGuest; break;
        case Stage::Idle: return;
    }
    char detail[128]{}, handoff[128]{};
    net_session_detail(detail, sizeof(detail));
    net_world_handoff_detail(handoff, sizeof(handoff));
    LOG_WARN("connection check: after %.0fs stage=%u notice=%u state=%u reason=%u host=%08x "
             "peers=%zu session=%s handoff=%s", now - wait.since, unsigned(stage),
             unsigned(notice), unsigned(state), unsigned(reason), host_id, net_peer_count(),
             detail, handoff);
    push_world_notice(notice);
}

void* pump_main(void* unused) {
    (void)unused;
    uint8_t buffer[2048];
    uint64_t iterations = 0;
    double next_report = monotonic_seconds() + 5.0;
    double next_pose_report = monotonic_seconds() + 15.0;
    double next_connection_check = 0;

    while (g_pump_running) {
        g_pump_beat_ms = MonotonicMs();
        double now = monotonic_seconds();
        iterations++;

        for (;;) {
            struct sockaddr_in addr{};
            socklen_t addr_size = sizeof(addr);
            ssize_t received = recvfrom(g_socket, buffer, sizeof(buffer), 0,
                                        reinterpret_cast<struct sockaddr*>(&addr), &addr_size);
            if (received <= 0) break;
            handle_packet(buffer, static_cast<size_t>(received), addr, now);
        }

        if (now >= g_next_hello) {
            send_hello();
            send_session_presence();
            g_next_hello = now + kHelloInterval;
        } else {
            pthread_mutex_lock(&g_session.lock);
            bool dirty = g_session.presence_dirty;
            pthread_mutex_unlock(&g_session.lock);
            if (dirty) send_session_presence();
        }

        if (now >= g_next_time) {
            g_next_time = now + kTimePacketInterval;
            bool publish = false;
            double value = 0.0;
            double rate = 0.0;
            pthread_mutex_lock(&g_time_lock);
            publish = g_local_time_in_game;
            value = g_local_time;
            rate = g_local_rate;
            pthread_mutex_unlock(&g_time_lock);
            if (publish && net_session_is_host()) {
                TimePacket packet{};
                packet.header.magic = kMagic;
                packet.header.type = kPacketTime;
                packet.time_passed = value;
                packet.rate = rate;

                pthread_once(&g_peers_lock_once, init_peers_lock);
                pthread_mutex_lock(&g_peers_lock);
                for (size_t i = 0; i < kMaxPeers; i++) {
                    if (!g_peers[i].active) continue;
                    if (!session_peer_eligible_locked(i, true)) continue;
                    struct sockaddr_in addr{};
                    addr.sin_family = AF_INET;
                    addr.sin_port = htons(g_peers[i].port);
                    inet_pton(AF_INET, g_peers[i].address, &addr.sin_addr);
                    send_to(&packet, sizeof(packet), addr);
                }
                pthread_mutex_unlock(&g_peers_lock);
            }
        }

        process_session_tick(now);

        for (size_t i = 0; i < kWorldMaxGuests; i++) {
            if (!g_guests[i].active) continue;
            if (now - g_guests[i].last_activity > kGuestIdleSeconds) {
                LOG_INFO("world: releasing idle guest %08x", g_guests[i].id);
                if (g_guests[i].total_chunks && !g_guests[i].finished)
                    push_world_notice(WorldNotice::SendFailed);
                release_guest(&g_guests[i]);
                continue;
            }
            pump_guest(g_guests[i], now);
        }

        LocalState local{};
        double local_published_at = 0.0;
        pthread_mutex_lock(&g_state_lock);
        local = g_local;
        local_published_at = g_local_publish_at;
        pthread_mutex_unlock(&g_state_lock);

        if (local.valid) {
            pthread_once(&g_peers_lock_once, init_peers_lock);
            pthread_mutex_lock(&g_peers_lock);
            for (size_t i = 0; i < kMaxPeers; i++) {
                if (!g_peers[i].active) continue;
                if (!session_peer_eligible_locked(i, true)) continue;
                if (now - g_peers[i].last_sent < kStateInterval) continue;
                PoseStreamStats& stream = g_pose_stream[i];
                int send_errno = 0;
                const int sent = send_state(g_peers[i], local, &send_errno);
                if (sent == sizeof(StatePacket)) {
                    ++stream.tx_ok;
                } else {
                    ++stream.tx_failed;
                    stream.last_send_errno = send_errno;
                }
                g_peers[i].last_sent = now;
            }
            pthread_mutex_unlock(&g_peers_lock);
        }

        {
            static double next_vehicle_send = 0.0;
            VehicleState vehicle{};
            bool driving = false;
            pthread_mutex_lock(&g_state_lock);
            if (g_local_vehicle.active) {
                vehicle = g_local_vehicle;
                driving = true;
            }
            pthread_mutex_unlock(&g_state_lock);
            if (driving && local.valid && now >= next_vehicle_send) {
                next_vehicle_send = now + kVehicleInterval;
                pthread_once(&g_peers_lock_once, init_peers_lock);
                pthread_mutex_lock(&g_peers_lock);
                for (size_t i = 0; i < kMaxPeers; i++) {
                    if (!g_peers[i].active) continue;
                    if (!session_peer_eligible_locked(i, true)) continue;
                    send_vehicle(g_peers[i], vehicle);
                }
                pthread_mutex_unlock(&g_peers_lock);
            }
        }

        drop_stale_peers(now);
        if (now >= next_connection_check) {
            connection_check_tick(now);
            next_connection_check = now + 1.0;
        }
        drop_stale_vehicles(now);
        service_world_events(now);
#if defined(SNMOD_BASE_GEOMETRY_CAPTURE)
        geometry_service(now);
        creature_motion_service();
#endif

        if (now >= next_report) {
            LOG_INFO("pump alive: %llu loops, peers=%zu, local_valid=%d, rx hello=%llu "
                     "state=%llu other=%llu bytes=%llu, events tx=%llu rx=%llu dup=%llu "
                     "pending=%zu",
                     (unsigned long long)iterations, net_peer_count(), local.valid ? 1 : 0,
                     net_rx_hello(), net_rx_state(), net_rx_other(), net_rx_bytes(),
                     net_world_event_tx(), net_world_event_rx(), net_world_event_dup(),
                     net_pending_world_event_count());
            next_report = now + 5.0;
        }
        if (now >= next_pose_report) {
            pthread_mutex_lock(&g_peers_lock);
            pthread_mutex_lock(&g_session.lock);
            LOG_INFO("pose session: local=%08x host=%08x epoch=%u member=%d world=%d "
                     "role_host=%d state=%d detail=%s", g_local_id, g_session.host_id,
                     g_session.epoch, g_session.local_member, g_session.local_has_world,
                     g_session.local_host, int(g_session.state), g_session.detail);
            pthread_mutex_unlock(&g_session.lock);
            for (size_t i = 0; i < kMaxPeers; ++i) {
                if (!g_peers[i].active) continue;
                const PoseStreamStats& stream = g_pose_stream[i];
                const char* block = session_peer_block_reason_locked(i, true);
                if (!local.valid) block = "local_pose_invalid";
                LOG_INFO("pose stream: peer=%08x endpoint=%s:%u tx_ok=%llu tx_failed=%llu "
                         "send_errno=%d tx_gate=%s sample_age=%.1f presence_age=%.1f "
                         "rx_seen=%llu rx_applied=%llu rx_blocked=%llu rx_stale=%llu "
                         "rx_age=%.1f applied_age=%.1f last_rx_block=%s flags=%x pos=%.2f/%.2f/%.2f "
                         "remote_flags=%x remote_host=%08x remote_epoch=%u protocol_ok=%d "
                         "game_match=%d mod_match=%d join_granted=%d grant_epoch=%u",
                         g_peers[i].id, g_peers[i].address, g_peers[i].port,
                         stream.tx_ok, stream.tx_failed, stream.last_send_errno,
                         block ? block : "open",
                         local_published_at > 0.0 ? now - local_published_at : -1.0,
                         g_remote[i].valid ? now - g_remote[i].last_presence : -1.0,
                         stream.rx_seen, stream.rx_applied, stream.rx_blocked, stream.rx_stale,
                         stream.last_rx > 0.0 ? now - stream.last_rx : -1.0,
                         stream.last_applied > 0.0 ? now - stream.last_applied : -1.0,
                         stream.last_rx_block ? stream.last_rx_block : "none",
                         g_peers[i].flags, g_peers[i].x, g_peers[i].y, g_peers[i].z,
                         g_remote[i].flags, g_remote[i].host_id, g_remote[i].epoch,
                         g_remote[i].valid && g_remote[i].protocol_v3,
                         strcmp(g_remote[i].game_build, kGameBuild) == 0,
                         strcmp(g_remote[i].mod_version, kModVersion) == 0,
                         g_remote[i].join_accepted, g_remote[i].admitted_epoch);
            }
            pthread_mutex_unlock(&g_peers_lock);
            next_pose_report = now + 15.0;
        }
        sleep_millis(10);
    }

    LOG_INFO("lan pump stopping (id=%08x)", g_local_id);
    return nullptr;
}

}

#if defined(SNMOD_BASE_GEOMETRY_CAPTURE)
bool net_geometry_enqueue(const base_geometry::GhostEnvelope& envelope) {
    return geometry_enqueue(envelope);
}
bool net_creature_probe_send(const creature_motion::Message& message) {return creature_motion_enqueue(message);}
bool net_creature_probe_take(creature_motion::Message* message) {return creature_motion_take(message, false);}
bool net_creature_pose_take(creature_motion::Message* message) {return creature_motion_take(message, true);}
size_t net_copy_world_peers(PeerState* out, size_t max) {
    if (!out || !max) return 0;
    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);
    size_t count = 0;
    for (size_t i = 0; i < kMaxPeers && count < max; ++i)
        if (session_peer_eligible_locked(i, true) && g_peers[i].seq_valid)
            out[count++] = g_peers[i];
    pthread_mutex_unlock(&g_peers_lock);
    return count;
}
bool net_geometry_take(uint32_t* origin, base_geometry::GhostEnvelope* out) {
    return geometry_take(origin, out);
}
bool net_geometry_session(uint8_t out_id[16], uint32_t* epoch) {
    if (!out_id || !epoch) return false;
    GeometrySession session = geometry_session();
    if (!session.valid) return false;
    memcpy(out_id, session.id, sizeof(session.id));
    *epoch = session.epoch;
    return true;
}
#endif

#include "autoload_request.inc"

void net_post_world_event(const WorldEvent& event, bool already_applied) {
    if (!event_kind_known(event.kind)) return;
    if ((event.kind == kWorldEventBuild || event.kind == kWorldEventProgress ||
         event.kind == kWorldEventRemove) &&
        !memchr(event.object_id, '\0', sizeof(event.object_id))) {
        LOG_WARN("event: %s refused, unterminated object id", event_kind_name(event.kind));
        return;
    }
    queue_local_event(event, already_applied);
}

bool net_try_post_world_event(const WorldEvent& event) {
    return (event.kind==kWorldEventLockerContents || event.kind==kWorldEventFishPickup ||
            event.kind==kWorldEventSharedProgress || event.kind==kWorldEventLockerMotion) &&
           queue_local_event(event,true);
}
uint32_t net_session_host_id() {
    pthread_mutex_lock(&g_session.lock);
    uint32_t id=g_session.host_id;
    pthread_mutex_unlock(&g_session.lock);return id;
}

size_t net_copy_world_events(WorldEvent* out, size_t max) {
    size_t count = 0;
    if (!event_lock_context()) return 0;
    while (count < max && g_event_inbox_tail != g_event_inbox_head) {
        out[count++] = g_event_inbox[g_event_inbox_tail];
        g_event_inbox_tail = (g_event_inbox_tail + 1) % kEventInboxSize;
    }
    pthread_mutex_unlock(&g_event_lock);
    return count;
}

size_t net_pending_world_event_count() {
    size_t count = 0;
    pthread_mutex_lock(&g_event_lock);
    for (const auto& slot : g_events.slots) {
        if (!slot.used) continue;
        for (const auto& recipient : g_events.recipients) {
            if (recipient.used && !recipient.history_lost &&
                slot.event.sequence >= recipient.first_sequence &&
                slot.event.sequence > recipient.acknowledged) { ++count; break; }
        }
    }
    pthread_mutex_unlock(&g_event_lock);
    return count;
}

unsigned long long net_world_event_rx() { return g_event_rx; }
unsigned long long net_world_event_tx() { return g_event_tx; }
unsigned long long net_world_event_dup() { return g_event_dup; }

void net_init() {
    if (g_socket >= 0) return;

    g_socket = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_socket < 0) {
        LOG_ERROR("socket() failed: %s", strerror(errno));
        return;
    }

    int reuse = 1;
    setsockopt(g_socket, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    int broadcast = 1;
    setsockopt(g_socket, SOL_SOCKET, SO_BROADCAST, &broadcast, sizeof(broadcast));

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(kLanPort);
    if (bind(g_socket, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        LOG_ERROR("bind(%u) failed: %s", kLanPort, strerror(errno));
        close(g_socket);
        g_socket = -1;
        return;
    }

    memset(g_peers, 0, sizeof(g_peers));
    memset(g_remote, 0, sizeof(g_remote));
    memset(&g_local, 0, sizeof(g_local));
    g_local_id = make_local_id();
    pthread_mutex_lock(&g_session.lock);
    g_session.state = kSessionDiscovering;
    g_session.reason = kJoinAccepted;
    snprintf(g_session.detail, sizeof(g_session.detail), "discovering");
    pthread_mutex_unlock(&g_session.lock);

    int flags = fcntl(g_socket, F_GETFL, 0);
    fcntl(g_socket, F_SETFL, flags | O_NONBLOCK);

    struct timeval timeout{};
    timeout.tv_sec = 0;
    timeout.tv_usec = 2000;
    setsockopt(g_socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    g_pump_running = true;
    if (pthread_create(&g_pump, nullptr, pump_main, nullptr) != 0) {
        LOG_ERROR("pthread_create failed: %s", strerror(errno));
        g_pump_running = false;
        close(g_socket);
        g_socket = -1;
        return;
    }

    g_pump_beat_ms = MonotonicMs();
    g_watchdog_running = true;
    if (pthread_create(&g_watchdog, nullptr, WatchdogMain, nullptr) != 0) {
        LOG_ERROR("watchdog pthread_create failed: %s", strerror(errno));
        g_watchdog_running = false;
    }

    LOG_INFO("lan transport ready: id=%08x udp/%u (pump thread + watchdog)", g_local_id, kLanPort);
}

void net_publish(const LocalState& local) {
    pthread_mutex_lock(&g_state_lock);
    g_local = local;
    g_local_publish_at = monotonic_seconds();
    pthread_mutex_unlock(&g_state_lock);
}

double net_sent_pose_age(uint32_t recipient, uint32_t sequence) {
    if (!recipient || !sequence) return -1;
    double sent_at = -1;
    pthread_mutex_lock(&g_state_lock);
    for (const auto& pose : g_sent_poses) {
        if (pose.recipient == recipient && pose.sequence == sequence) {
            sent_at = pose.sent_at;
            break;
        }
    }
    pthread_mutex_unlock(&g_state_lock);
    return sent_at < 0 ? -1 : monotonic_seconds() - sent_at;
}

void net_publish_vehicle(const VehicleState& vehicle) {
    pthread_mutex_lock(&g_state_lock);
    g_local_vehicle = vehicle;
    pthread_mutex_unlock(&g_state_lock);
}

size_t net_copy_vehicles(VehicleState* out, size_t max) {
    if (!out || max == 0) return 0;
    size_t written = 0;
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxVehicles && written < max; i++) {
        if (!g_vehicles[i].active) continue;
        out[written++] = g_vehicles[i];
    }
    pthread_mutex_unlock(&g_peers_lock);
    return written;
}

size_t net_peer_count() {
    size_t count = 0;
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxPeers; i++) {
        if (g_peers[i].active) count++;
    }
    pthread_mutex_unlock(&g_peers_lock);
    return count;
}

size_t net_copy_peers(PeerState* out, size_t max) {
    if (!out || max == 0) return 0;
    size_t written = 0;
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxPeers && written < max; i++) {
        if (!g_peers[i].active) continue;
        out[written++] = g_peers[i];
    }
    pthread_mutex_unlock(&g_peers_lock);
    return written;
}

uint32_t net_local_id() {
    return g_local_id;
}

size_t net_copy_sessions(SessionCandidate* out, size_t max) {
    if (!out || max == 0) return 0;
    size_t count = 0;
    double now = monotonic_seconds();
    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < kMaxPeers && count < max; ++i) {
        const RemotePresence& remote = g_remote[i];
        if (!g_peers[i].active || !remote.valid || !remote.protocol_v3 ||
            now - remote.last_presence > kPeerTimeout ||
            !(remote.flags & kSessionFlagIsHost) ||
            !bytes_nonzero(remote.session_id, sizeof(remote.session_id))) {
            continue;
        }
        SessionCandidate& candidate = out[count++];
        memset(&candidate, 0, sizeof(candidate));
        candidate.host_id = g_peers[i].id;
        candidate.session_epoch = remote.epoch;
        memcpy(candidate.session_id, remote.session_id, sizeof(candidate.session_id));
        memcpy(candidate.content_guid, remote.content_guid, sizeof(candidate.content_guid));
        memcpy(candidate.slot, remote.slot, sizeof(candidate.slot));
        memcpy(candidate.game_build, remote.game_build, sizeof(candidate.game_build));
        memcpy(candidate.mod_version, remote.mod_version, sizeof(candidate.mod_version));
        candidate.player_count = remote.player_count;
        candidate.max_players = remote.max_players;
        candidate.compatible = strcmp(remote.game_build, kGameBuild) == 0 &&
                               strcmp(remote.mod_version, kModVersion) == 0;
        candidate.reason = strcmp(remote.game_build, kGameBuild) != 0
                               ? kJoinGameMismatch
                               : (strcmp(remote.mod_version, kModVersion) != 0
                                      ? kJoinModMismatch
                                      : kJoinAccepted);
    }
    pthread_mutex_unlock(&g_peers_lock);
    return count;
}

bool net_session_guest_world(const char* slot, uint8_t out_guid[16]) {
    if (!slot || !*slot || !out_guid) return false;
    pthread_mutex_lock(&g_session.lock);
    const bool valid = g_session.state == kSessionGuest && g_session.active &&
        g_session.local_member && !g_session.local_host && !g_session.explicit_leave &&
        g_session.content_guid_valid && strcmp(slot, g_session.slot) == 0;
    if (valid) memcpy(out_guid, g_session.content_guid, sizeof(g_session.content_guid));
    pthread_mutex_unlock(&g_session.lock);
    return valid;
}

SessionState net_session_state() {
    pthread_mutex_lock(&g_session.lock);
    SessionState state = g_session.state;
    pthread_mutex_unlock(&g_session.lock);
    if (state != kSessionDiscovering && state != kSessionHostVisible &&
        state != kSessionIncompatible) {
        return state;
    }
    SessionCandidate candidates[kMaxSessionCandidates]{};
    size_t count = net_copy_sessions(candidates, kMaxSessionCandidates);
    if (count == 0) return kSessionDiscovering;
    for (size_t i = 0; i < count; ++i)
        if (candidates[i].compatible) return kSessionHostVisible;
    return kSessionIncompatible;
}

SessionJoinStatus net_session_reason() {
    pthread_mutex_lock(&g_session.lock);
    SessionState state = g_session.state;
    SessionJoinStatus reason = g_session.reason;
    pthread_mutex_unlock(&g_session.lock);
    if (state != kSessionDiscovering && state != kSessionHostVisible &&
        state != kSessionIncompatible) {
        return reason;
    }
    SessionCandidate candidates[kMaxSessionCandidates]{};
    size_t count = net_copy_sessions(candidates, kMaxSessionCandidates);
    for (size_t i = 0; i < count; ++i) {
        if (candidates[i].compatible) return kJoinAccepted;
    }
    return count ? candidates[0].reason : kJoinAccepted;
}

void net_session_detail(char* out, size_t capacity) {
    if (!out || capacity == 0) return;
    pthread_mutex_lock(&g_session.lock);
    snprintf(out, capacity, "%s", g_session.detail[0] ? g_session.detail : "discovering");
    pthread_mutex_unlock(&g_session.lock);
}

bool net_session_is_host() {
    pthread_mutex_lock(&g_session.lock);
    bool host = g_session.local_host && g_session.local_member &&
                g_session.local_has_world;
    pthread_mutex_unlock(&g_session.lock);
    return host;
}

bool net_session_join(uint32_t host_id, const uint8_t session_id[16]) {
    if (!host_id || !session_id || !bytes_nonzero(session_id, 16)) return false;
    RemotePresence selected{};
    bool found = false;
    pthread_once(&g_peers_lock_once, init_peers_lock);
    pthread_mutex_lock(&g_peers_lock);
    int index = peer_index_by_id(host_id);
    if (index >= 0) {
        const RemotePresence& remote = g_remote[index];
        found = remote.valid && remote.protocol_v3 &&
                (remote.flags & kSessionFlagIsHost) &&
                same_session(remote.session_id, session_id) &&
                monotonic_seconds() - remote.last_presence <= kPeerTimeout;
        if (found) selected = remote;
    }
    pthread_mutex_unlock(&g_peers_lock);
    if (!found) return false;

    SessionJoinStatus reason = kJoinAccepted;
    if (strcmp(selected.game_build, kGameBuild) != 0) reason = kJoinGameMismatch;
    else if (strcmp(selected.mod_version, kModVersion) != 0) reason = kJoinModMismatch;
    if (reason != kJoinAccepted) {
        pthread_mutex_lock(&g_session.lock);
        session_set_state_locked(kSessionIncompatible, reason,
                                 reason == kJoinGameMismatch ? "game build mismatch"
                                                              : "mod build mismatch");
        pthread_mutex_unlock(&g_session.lock);
        return false;
    }

    uint64_t nonce = 0;
    random_bytes(reinterpret_cast<uint8_t*>(&nonce), sizeof(nonce));
    if (nonce == 0) nonce = (static_cast<uint64_t>(monotonic_seconds() * 1000000.0) << 16) |
                            static_cast<uint64_t>(g_local_id);
    pthread_mutex_lock(&g_session.lock);
    if (g_session.world_active || g_session.local_has_world || g_session.local_host ||
        g_session.join_request_pending ||
        g_session.join_accepted) {
        pthread_mutex_unlock(&g_session.lock);
        return false;
    }
    g_session.selected = true;
    g_session.selected_host = host_id;
    g_session.selected_epoch = selected.epoch;
    memcpy(g_session.selected_session, selected.session_id, sizeof(g_session.selected_session));
    memcpy(g_session.selected_guid, selected.content_guid, sizeof(g_session.selected_guid));
    snprintf(g_session.selected_slot, sizeof(g_session.selected_slot), "%s", selected.slot);
    g_session.join_nonce = nonce;
    g_session.join_request_pending = true;
    g_session.join_accepted = false;
    g_session.last_join_send = 0.0;
    g_session.join_started = monotonic_seconds();
    g_session.reason = kJoinAccepted;
    session_set_state_locked(kSessionJoinPending, kJoinAccepted, "join request pending");
    push_world_notice(WorldNotice::HostFound);
    pthread_mutex_unlock(&g_session.lock);
    return true;
}

void net_session_leave() {
    pthread_mutex_lock(&g_session.lock);
    if (g_session.active || g_session.join_request_pending || g_session.selected) {
        g_session.explicit_leave = true;
    }
    pthread_mutex_unlock(&g_session.lock);
}

#include "session_world_context.inc"
#include "session_launch_role.inc"
#include "menu_lobby.inc"

#include "session_local_world.inc"

void net_session_set_world_active(bool active) {
    pthread_mutex_lock(&g_session.lock);
    g_session.world_active = active;
    pthread_mutex_unlock(&g_session.lock);
}


void net_set_local_time(double time_passed, bool in_game, double rate) {
    pthread_mutex_lock(&g_time_lock);
    g_local_time = time_passed;
    g_local_time_in_game = in_game;
    g_local_rate = rate;
    pthread_mutex_unlock(&g_time_lock);
}

bool net_host_time(double* time_passed, double* recv_at, double* rate) {
    pthread_mutex_lock(&g_time_lock);
    bool valid = g_host_time_valid;
    if (valid) {
        *time_passed = g_host_time;
        *recv_at = g_host_time_at;
        *rate = g_host_rate;
    }
    pthread_mutex_unlock(&g_time_lock);
    return valid;
}

void net_offer_world(const WorldPayload* payload, const char* slot) {
    WorldOffer* next = nullptr;
    if (payload && payload->valid && payload->file_count == kWorldFileCount) {
        if (slot && *slot && strlen(slot) < 24) {
            size_t total = 0;
            for (int i = 0; i < kWorldFileCount; i++) total += payload->files[i].size;
            if (total > kWorldOfferLimit) {
                LOG_WARN("world: capture is %zu bytes, over the %zu byte offer limit, "
                         "not serving it",
                         total, kWorldOfferLimit);
            } else {
                next = static_cast<WorldOffer*>(calloc(1, sizeof(WorldOffer)));
                if (next) {
                    next->valid = true;
                    next->file_count = payload->file_count;
                    next->total_bytes = total;
                    snprintf(next->slot, sizeof(next->slot), "%s", slot);
                    for (int i = 0; i < kWorldFileCount; i++) {
                        snprintf(next->files[i].name, sizeof(next->files[i].name), "%s",
                                 payload->files[i].name);
                        next->files[i].size = payload->files[i].size;
                        next->files[i].checksum = payload->files[i].checksum;
                        next->files[i].data =
                            static_cast<uint8_t*>(malloc(payload->files[i].size));
                        if (!next->files[i].data) {
                            LOG_ERROR("world: out of memory offering %s",
                                      payload->files[i].name);
                            for (int k = 0; k < kWorldFileCount; k++) {
                                free(next->files[k].data);
                                next->files[k].data = nullptr;
                            }
                            free(next);
                            next = nullptr;
                            break;
                        }
                        memcpy(next->files[i].data, payload->files[i].data,
                               payload->files[i].size);
                    }
                }
            }
        } else {
            LOG_WARN("world: capture has no slot name or its name exceeds the manifest field, "
                     "not serving it");
        }
    }

    pthread_mutex_lock(&g_offer_lock);
    WorldOffer* old = g_offer_snapshot;
    g_offer_snapshot = next;
    if (next) {
        g_offer_generation++;
        next->generation = g_offer_generation;
        next->refs = 1;
    }
    if (old) offer_release_locked(old);
    pthread_mutex_unlock(&g_offer_lock);
    if (next) {
        LOG_INFO("world: offering local world (gen %llu), %zu bytes across %d files",
                 (unsigned long long)next->generation, next->total_bytes, next->file_count);
    } else {
        LOG_INFO("world: offer cleared, in-flight guests finish their old transfer");
    }
}

uint64_t net_world_offer_generation() {
    pthread_mutex_lock(&g_offer_lock);
    uint64_t gen = (g_offer_snapshot && g_offer_snapshot->valid)
                       ? g_offer_snapshot->generation
                       : 0;
    pthread_mutex_unlock(&g_offer_lock);
    return gen;
}

WorldHandoffState net_world_handoff_state() {
    pthread_mutex_lock(&g_handoff_lock);
    WorldHandoffState state = g_handoff_state;
    pthread_mutex_unlock(&g_handoff_lock);
    return state;
}

void net_world_handoff_slot(char* out, size_t capacity) {
    if (!out || capacity == 0) return;
    pthread_mutex_lock(&g_handoff_lock);
    snprintf(out, capacity, "%s", g_handoff_slot);
    pthread_mutex_unlock(&g_handoff_lock);
}

void net_world_handoff_detail(char* out, size_t capacity) {
    if (!out || capacity == 0) return;
    pthread_mutex_lock(&g_handoff_lock);
    snprintf(out, capacity, "%s", g_handoff_detail);
    pthread_mutex_unlock(&g_handoff_lock);
}

void net_world_handoff_clear() { set_handoff(kWorldHandoffIdle, "", ""); }

bool net_take_world_notice(WorldNotice* notice) {
    if (!notice || pthread_mutex_trylock(&g_world_notice_lock) != 0) return false;
    const bool available = g_world_notice_count != 0;
    if (available) {
        *notice = g_world_notices[g_world_notice_head];
        g_world_notice_head = (g_world_notice_head + 1) % kWorldNoticeCapacity;
        --g_world_notice_count;
    }
    pthread_mutex_unlock(&g_world_notice_lock);
    return available;
}
