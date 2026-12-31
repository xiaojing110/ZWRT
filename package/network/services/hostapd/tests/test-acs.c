/* Exercise actual ACS logic with synthetic nl80211 survey records. */
#include <assert.h>
#include "ap/acs.c"

static struct wpa_scan_res obs = { .freq = 5180 };
static struct wpa_scan_res *observations[] = { &obs };
static struct wpa_scan_results results = { .res = observations, .num = 1 };
static int requests, null_results;

struct wpa_scan_results * hostapd_driver_get_scan_results(struct hostapd_data *hapd)
{
    requests++;
    return null_results ? NULL : &results;
}
void wpa_scan_results_free(struct wpa_scan_results *r) { assert(r == &results); }
static int completions, completion_status;
int hostapd_setup_interface_complete(struct hostapd_iface *iface, int err) { completions++; completion_status=err; return err; }
int eloop_cancel_timeout(eloop_timeout_handler handler, void *ap, void *user) { return 0; }
int eloop_register_timeout(unsigned int s, unsigned int us, eloop_timeout_handler handler, void *ap, void *user) { abort(); }
int hostapd_disable_iface(struct hostapd_iface *iface) { return 0; }
int hostapd_driver_scan(struct hostapd_data *h, struct wpa_driver_scan_params *p) { abort(); }
int hostapd_drv_do_acs(struct hostapd_data *h) { abort(); }
void hostapd_set_state(struct hostapd_iface *iface, enum hostapd_iface_state s) { abort(); }
void _wpa_msg(void *ctx, int level, const char *fmt, ...) {}
void hostapd_logger(void *ctx, const u8 *addr, unsigned int module, int level, const char *fmt, ...) {}
void * os_zalloc(size_t size) { return calloc(1,size); }

static struct hostapd_channel_data * select_from_samples(struct hostapd_iface *iface)
{
#ifdef LEGACY_ACS_OPTIONS
    return acs_study_options(iface) == 0 ? acs_find_ideal_chan(iface) : NULL;
#else
    return acs_study_options(iface);
#endif
}

#define T SURVEY_HAS_CHAN_TIME
#define B SURVEY_HAS_CHAN_TIME_BUSY
#define R SURVEY_HAS_CHAN_TIME_RX
#define X SURVEY_HAS_CHAN_TIME_TX
#define N SURVEY_HAS_NF
#define S(f,t,b,rx,tx) { .filled=(f), .channel_time=(t), .channel_time_busy=(b), .channel_time_rx=(rx), .channel_time_tx=(tx), .nf=((f)&N) ? -95 : 0 }
struct scenario {
    const char *name;
    struct freq_survey first, second, extra;
    int automatic, no_bss;
};
static struct scenario cases[] = {
    {"list_only_invalid_allowed", S(T|B,0,0,0,0), S(T|B,100,40,0,0)},
    {"normal", S(T|B|N,100,30,0,0), S(T|B|N,100,40,0,0)},
    {"no_noise", S(T|B,100,30,0,0), S(T|B,100,40,0,0)},
    {"rx_only", S(T|R,100,0,30,0), S(T|R,100,0,40,0)},
    {"rx_tx", S(T|R|X,100,0,10,70), S(T|R|X,100,0,20,0)},
    {"valid_idle", S(T|B,100,0,0,0), S(T|B,100,1,0,0)},
    {"zero_time", S(T|B|R|X,0,0,0,0), S(T|B,100,30,0,0)},
    {"missing_time", S(B,0,10,0,0), S(T|B,100,30,0,0)},
    {"missing_busy_rx", S(T,100,0,0,0), S(T|B,100,30,0,0)},
    {"tx_eq_time", S(T|B|X,100,100,0,100), S(T|B,100,30,0,0)},
    {"tx_gt_time", S(T|B|X,100,110,0,101), S(T|B,100,30,0,0)},
    {"mixed", S(T|B,100,60,0,0), S(T|B,100,40,0,0), S(T|B,0,0,0,0)},
    {"all_unusable", S(T|B,0,0,0,0), S(T,100,0,0,0)},
    {"all_unusable_any_mode", S(T|B,0,0,0,0), S(T|B|X,100,100,0,100), {0},1},
    {"all_unusable_no_bss_results", S(T|B,0,0,0,0), S(T|B,0,0,0,0), {0},0,1},
    {"tx_gt_busy", S(T|B|X,100,2,0,10), S(T|B,100,30,0,0)},
    {"valid_tx", S(T|B|X,100,50,0,40), S(T|B,100,30,0,0)},
    {"busy_gt_time", S(T|B,100,101,0,0), S(T|B,100,30,0,0)},
    {"busy_eq_time", S(T|B|X,100,100,0,99), S(T|B,100,30,0,0)},
    {"rx_gt_window", S(T|R|X,100,0,31,70), S(T|B,100,30,0,0)},
    {"rx_eq_window", S(T|R|X,100,0,30,70), S(T|B,100,30,0,0)},
    {"busy_preferred", S(T|B|R,100,30,101,120), S(T|B,100,40,0,0)},
    {"mixed_invalid_busy", S(T|B,100,101,0,0), S(T|B,100,40,0,0), S(T|B,100,20,0,0)},
};
static void layout(int n, int empty, int partial)
{
    struct hostapd_channel_data ch[16] = {0};
    struct freq_survey survey[16] = {0};
    struct hostapd_hw_modes mode = { .mode=n==1 ? HOSTAPD_MODE_IEEE80211G : HOSTAPD_MODE_IEEE80211A,
        .num_channels=2*n, .channels=ch };
    struct hostapd_config cfg = { .hw_mode=mode.mode, .ieee80211ac=n!=1 };
    struct hostapd_data *bss = NULL;
    struct hostapd_iface iface = { .bss=&bss, .conf=&cfg, .hw_features=&mode, .current_mode=&mode,
        .num_hw_features=1, .chans_surveyed=2*n, .lowest_nf=-95 };
    if (n>1)
        hostapd_set_oper_chwidth(&cfg, n==4 ? CONF_OPER_CHWIDTH_80MHZ : CONF_OPER_CHWIDTH_160MHZ);
    for (int i=0; i<2*n; i++) {
        ch[i].chan=n==1 ? (i==0 ? 1 : 6) : (i<n ? 36 : 100) + (i % n)*4;
        ch[i].freq=n==1 ? 2407 + 5*ch[i].chan : 5000 + 5*ch[i].chan;
        ch[i].allowed_bw=HOSTAPD_CHAN_WIDTH_20|HOSTAPD_CHAN_WIDTH_80|HOSTAPD_CHAN_WIDTH_160;
        if (empty==2 && i==2*n-1) ch[i].allowed_bw=HOSTAPD_CHAN_WIDTH_20;
        dl_list_init(&ch[i].survey_list);
        survey[i].filled=T|B;
        int invalid = i<n && empty && (!partial || i==0);
        survey[i].channel_time=invalid ? 0 : 100;
        survey[i].channel_time_busy=invalid ? 0 : i<n ? (partial ? 41 : 25) : 40;
        dl_list_add_tail(&ch[i].survey_list, &survey[i].list);
    }
    requests=0; null_results=0;
    struct hostapd_channel_data *best = select_from_samples(&iface);
    printf("layout_%d_%s\t%d\t%d\t%.5Lg\t%.5Lg\t%d\n", n*20, empty==2 ? "width_limited" : partial ? "partial" : empty ? "empty" : "normal",
        best ? best->chan : 0, requests, ch[0].interference_factor, ch[n].interference_factor, survey[0].nf);
}

/* 36 and 100 are the only permitted primaries in the first two trials.
 * The quieter primary 36 must lose when its three neighbours are busy.
 * In the EHT trial the first segment promotes its second channel, but the
 * selected segment starts with its own primary and must puncture 104. */
enum segment_case { CHAN_LIST, FREQ_LIST, EHT_PUNCT };
static void compare_segments(enum segment_case trial)
{
    static const char *names[] = { "segment_chanlist", "segment_freqlist", "segment_eht" };
    static const int restricted[] = { 10, 90, 90, 90, 30, 40, 40, 40 };
    static const int eht[] = { 80, 50, 70, 70, 10, 90, 10, 10 };
    const int *busy = trial == EHT_PUNCT ? eht : restricted;
    struct hostapd_channel_data ch[8] = {0};
    struct freq_survey survey[8] = {0};
    struct hostapd_hw_modes mode = {
        .mode = HOSTAPD_MODE_IEEE80211A, .num_channels = 8, .channels = ch
    };
    struct hostapd_config cfg = { .hw_mode = mode.mode, .ieee80211ac = 1 };
    struct hostapd_data *bss = NULL;
    struct hostapd_iface iface = {
        .bss = &bss, .conf = &cfg, .hw_features = &mode, .current_mode = &mode,
        .num_hw_features = 1, .chans_surveyed = 8, .lowest_nf = -95
    };
    struct wpa_freq_range allowed[2] = {
        { .min = 36, .max = 36 }, { .min = 100, .max = 100 }
    };

    if (trial == CHAN_LIST) {
        cfg.acs_ch_list.range = allowed;
        cfg.acs_ch_list.num = 2;
    } else if (trial == FREQ_LIST) {
        allowed[0].min = allowed[0].max = 5180;
        allowed[1].min = allowed[1].max = 5500;
        cfg.acs_freq_list.range = allowed;
        cfg.acs_freq_list.num = 2;
    } else {
        cfg.ieee80211ax = cfg.ieee80211be = 1;
        cfg.punct_acs_threshold = 200;
    }
    hostapd_set_oper_chwidth(&cfg, CONF_OPER_CHWIDTH_80MHZ);
    for (int i = 0; i < 8; ++i) {
        ch[i].chan = (i < 4 ? 36 : 100) + (i % 4) * 4;
        ch[i].freq = 5000 + 5 * ch[i].chan;
        ch[i].allowed_bw = HOSTAPD_CHAN_WIDTH_20 | HOSTAPD_CHAN_WIDTH_80;
        dl_list_init(&ch[i].survey_list);
        survey[i].filled = T | B;
        survey[i].channel_time = 100;
        survey[i].channel_time_busy = busy[i];
        dl_list_add_tail(&ch[i].survey_list, &survey[i].list);
    }
    requests = null_results = 0;
    struct hostapd_channel_data *best = select_from_samples(&iface);
    int aux = trial == EHT_PUNCT ? ch[4].punct_bitmap : survey[0].nf;
    printf("%s\t%d\t%d\t%.5Lg\t%.5Lg\t%d\n", names[trial], best ? best->chan : 0,
           requests, ch[0].interference_factor, ch[4].interference_factor, aux);
}

static void repeated(void)
{
    struct hostapd_channel_data ch[2] = { { .chan=36, .freq=5180 }, { .chan=40, .freq=5200 } };
    struct hostapd_hw_modes mode = { .mode=HOSTAPD_MODE_IEEE80211A, .num_channels=2, .channels=ch };
    struct hostapd_config cfg = { .hw_mode=mode.mode };
    struct hostapd_data *bss = NULL;
    struct hostapd_iface iface = { .bss=&bss, .conf=&cfg, .hw_features=&mode, .current_mode=&mode, .num_hw_features=1, .lowest_nf=-95 };
    for (int i=0; i<2; ++i) ch[i].allowed_bw=HOSTAPD_CHAN_WIDTH_20;
    requests=0; null_results=0;
    acs_cleanup_mode(&mode);
    assert(select_from_samples(&iface)->chan==40);
    acs_cleanup_mode(&mode);
    int stale = ch[0].interference_bss_based || ch[1].interference_bss_based;
    struct freq_survey valid = S(T|B,100,10,0,0);
    iface.chans_surveyed=1;
    dl_list_add_tail(&ch[0].survey_list, &valid.list);
    assert(select_from_samples(&iface));
    printf("after_bss_fallback\t%d\t%d\t%.5Lg\t%.5Lg\t%d\n", acs_find_ideal_chan(&iface)->chan, requests,
            ch[0].interference_factor, ch[1].interference_factor, stale);
}

static void callback_error(void)
{
    struct hostapd_channel_data ch = { .chan=36, .freq=5180, .allowed_bw=HOSTAPD_CHAN_WIDTH_20 };
    struct hostapd_hw_modes mode = { .mode=HOSTAPD_MODE_IEEE80211A, .num_channels=1, .channels=&ch };
    struct hostapd_config cfg = { .hw_mode=mode.mode };
    struct hostapd_data *bss = NULL;
    struct hostapd_iface iface = { .bss=&bss, .conf=&cfg, .hw_features=&mode, .current_mode=&mode, .num_hw_features=1, .lowest_nf=-95 };
    requests=0; null_results=1; completions=0;
    acs_cleanup_mode(&mode);
    acs_study(&iface);
    printf("single_completion\t%d\t%d\t0\t0\t-95\n", completions, requests);
}

static void test_primary(int wide, int restricted)
{
    struct hostapd_channel_data ch[4] = {0};
    struct freq_survey records[4] = {0};
    struct hostapd_hw_modes mode = { .mode=wide ? HOSTAPD_MODE_IEEE80211A : HOSTAPD_MODE_IEEE80211G,
        .num_channels=wide ? 4 : 2, .channels=ch };
    struct hostapd_config cfg = { .hw_mode=wide ? HOSTAPD_MODE_IEEE80211ANY : mode.mode, .ieee80211ac=wide,
        .ieee80211n=1, .secondary_channel=1 };
    struct hostapd_data *bss = NULL;
    struct hostapd_iface iface = { .bss=&bss, .conf=&cfg, .hw_features=&mode, .current_mode=wide ? NULL : &mode,
        .num_hw_features=1, .chans_surveyed=mode.num_channels, .lowest_nf=-95 };
    struct wpa_freq_range range = { .min=wide ? 40 : 5, .max=wide ? 48 : 5 };
    if (restricted) {
        cfg.acs_ch_list.range=&range;
        cfg.acs_ch_list.num=1;
    }
    if (wide)
        hostapd_set_oper_chwidth(&cfg, CONF_OPER_CHWIDTH_80MHZ);
    for (int i=0; i<mode.num_channels; ++i) {
        ch[i].chan=(wide ? 36 : 1) + 4*i;
        ch[i].freq=(wide ? 5000 : 2407) + 5*ch[i].chan;
        ch[i].allowed_bw=HOSTAPD_CHAN_WIDTH_20|HOSTAPD_CHAN_WIDTH_40P|HOSTAPD_CHAN_WIDTH_80;
        dl_list_init(&ch[i].survey_list);
        records[i].filled=T|B;
        records[i].channel_time=i==1 ? 100 : 0;
        records[i].channel_time_busy=i==1 ? 16 : 0;
        dl_list_add_tail(&ch[i].survey_list, &records[i].list);
    }
    requests=0; null_results=0;
    struct hostapd_channel_data *best = select_from_samples(&iface);
    printf("primary_%d_%s\t%d\t%d\t%.5Lg\t%.5Lg\t%d\n", wide ? 80 : 40, restricted ? "list" : "all",
        best ? best->chan : 0, requests, ch[0].interference_factor, ch[1].interference_factor, records[0].nf);
}

/* Pure HT has no VHT/HE/EHT center segment to fix up. When the primary
 * changes on 5 GHz, the secondary must stay in the same 40 MHz pair. */
static void ht40_5ghz(int upper, int automatic)
{
    struct hostapd_channel_data ch[2] = { { .chan=36, .freq=5180 }, { .chan=40, .freq=5200 } };
    struct hostapd_hw_modes mode = { .mode=HOSTAPD_MODE_IEEE80211A, .num_channels=2, .channels=ch };
    struct hostapd_config cfg = { .hw_mode=automatic ? HOSTAPD_MODE_IEEE80211ANY : mode.mode,
        .ieee80211n=1, .secondary_channel=upper ? 1 : -1, .no_pri_sec_switch=1 };
    struct hostapd_data hapd = {0}, *bss = &hapd;
    struct hostapd_iface iface = { .bss=&bss, .conf=&cfg, .hw_features=&mode, .current_mode=automatic ? NULL : &mode,
        .num_hw_features=1, .chans_surveyed=2, .lowest_nf=-95 };
    acs_cleanup_mode(&mode);
    for (int i=0; i<2; i++) {
        struct freq_survey *survey = calloc(1, sizeof(*survey));
        assert(survey);
        ch[i].allowed_bw=HOSTAPD_CHAN_WIDTH_20 | (i ? HOSTAPD_CHAN_WIDTH_40M : HOSTAPD_CHAN_WIDTH_40P);
        survey->filled=T|B;
        survey->channel_time=100;
        survey->channel_time_busy=i==upper ? 10 : 80;
        dl_list_add_tail(&ch[i].survey_list, &survey->list);
    }
    requests=0; null_results=0; completions=0; completion_status=-1;
    acs_study(&iface);
    printf("ht40_5g_%s_%s\t%d\t%d\t%d\t0\t%d\n", upper ? "upper" : "lower", automatic ? "any" : "a",
        cfg.channel, requests, completions==1 && completion_status==0, cfg.secondary_channel);
    acs_cleanup_mode(&mode);
}

int main(void)
{
    for (size_t k = 0; k < ARRAY_SIZE(cases); k++) {
        struct scenario *c = &cases[k];
        struct hostapd_channel_data channels[2] = { { .chan=36, .freq=5180 }, { .chan=40, .freq=5200 } };
        struct hostapd_hw_modes mode = { .mode=HOSTAPD_MODE_IEEE80211A, .num_channels=2, .channels=channels };
        struct hostapd_config cfg = { .hw_mode=c->automatic ? HOSTAPD_MODE_IEEE80211ANY : mode.mode };
        struct wpa_freq_range range = { .min=36, .max=36 };
        if (!strcmp(c->name, "list_only_invalid_allowed")) {
            cfg.acs_ch_list.range = &range;
            cfg.acs_ch_list.num = 1;
        }
        struct hostapd_data *bss = NULL;
        struct hostapd_iface iface = { .bss=&bss, .conf=&cfg, .hw_features=&mode,
            .current_mode=c->automatic ? NULL : &mode, .num_hw_features=1, .chans_surveyed=2, .lowest_nf=-95 };
        for (int i=0; i<2; ++i) {
            channels[i].allowed_bw=HOSTAPD_CHAN_WIDTH_20;
            dl_list_init(&channels[i].survey_list);
        }
        dl_list_add_tail(&channels[0].survey_list, &c->first.list);
        dl_list_add_tail(&channels[1].survey_list, &c->second.list);
        if (c->extra.filled) dl_list_add_tail(&channels[0].survey_list, &c->extra.list);
        requests=0; null_results=c->no_bss;
        struct hostapd_channel_data *best = select_from_samples(&iface);
        printf("%s\t%d\t%d\t%.5Lg\t%.5Lg\t%d\n", c->name, best ? best->chan : 0, requests,
            channels[0].interference_factor, channels[1].interference_factor, c->first.nf);
    }
    layout(1,0,0);
    layout(1,1,0);
    layout(4,0,0);
    layout(4,1,0);
    layout(4,1,1);
    layout(4,2,0);
    layout(8,0,0);
    layout(8,1,0);
    layout(8,1,1);
    compare_segments(CHAN_LIST);
    compare_segments(FREQ_LIST);
    compare_segments(EHT_PUNCT);
    repeated();
    callback_error();
    test_primary(1,0);
    test_primary(1,1);
    test_primary(0,0);
    test_primary(0,1);
    for (int upper=0; upper<2; upper++)
        for (int automatic=0; automatic<2; automatic++)
            ht40_5ghz(upper, automatic);
    return 0;
}
