/*
 * Pageant: the PuTTY Authentication Agent.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <ctype.h>
#include <assert.h>
#include <tchar.h>

#include "putty.h"
#include "ssh.h"
#include "misc.h"
#include "tree234.h"
#include "security-api.h"
#include "cryptoapi.h"
#include "pageant.h"
#include "licence.h"
#include "pageant-rc.h"
#include "webauthn-unlock.h"

#include <shellapi.h>

#include <aclapi.h>
#ifdef DEBUG_IPC
#define _WIN32_WINNT 0x0500            /* for ConvertSidToStringSid */
#include <sddl.h>
#endif

#define WM_SYSTRAY   (WM_APP + 6)
#define WM_SYSTRAY2  (WM_APP + 7)

#define APPNAME "Pageant"

/* Titles and class names for invisible windows. IPCWINTITLE and
 * IPCCLASSNAME are critical to backwards compatibility: WM_COPYDATA
 * based Pageant clients will call FindWindow with those parameters
 * and expect to find the Pageant IPC receiver. */
#define TRAYWINTITLE  "Pageant"
#define TRAYCLASSNAME "PageantSysTray"
#define IPCWINTITLE   "Pageant"
#define IPCCLASSNAME  "Pageant"

static HWND traywindow;
static HWND keylist;
static HWND aboutbox;
static HMENU systray_menu, session_menu;
static bool already_running;
static FingerprintType fptype = SSH_FPTYPE_DEFAULT;

static char *putty_path;
static bool restrict_putty_acl = false;

/* CWD for "add key" file requester. */
static filereq_saved_dir *keypath = NULL;

/* From MSDN: In the WM_SYSCOMMAND message, the four low-order bits of
 * wParam are used by Windows, and should be masked off, so we shouldn't
 * attempt to store information in them. Hence all these identifiers have
 * the low 4 bits clear. Also, identifiers should < 0xF000. */

#define IDM_CLOSE              0x0010
#define IDM_VIEWKEYS           0x0020
#define IDM_ADDKEY             0x0030
#define IDM_ADDKEY_ENCRYPTED   0x0040
#define IDM_REMOVE_ALL         0x0050
#define IDM_REENCRYPT_ALL      0x0060
#define IDM_HELP               0x0070
#define IDM_ABOUT              0x0080
#define IDM_PUTTY              0x0090
#define IDM_LOCK_ALL           0x00A0
#define IDM_AUTOLOCK           0x00B0
#define IDM_SESSIONS_BASE      0x1000
#define IDM_SESSIONS_MAX       0x2000
#define PUTTY_REGKEY      "Software\\SimonTatham\\PuTTY\\Sessions"
#define PUTTY_DEFAULT     "Default%20Settings"
static int initial_menuitems_count;

/* Session change notifications (wtsapi32.dll, loaded dynamically) */
DECL_WINDOWS_FUNCTION(static, BOOL, WTSRegisterSessionNotification,
                      (HWND, DWORD));
#ifndef WM_WTSSESSION_CHANGE
#define WM_WTSSESSION_CHANGE 0x02B1
#endif
#ifndef NOTIFY_FOR_THIS_SESSION
#define NOTIFY_FOR_THIS_SESSION 0
#endif
#ifndef WTS_CONSOLE_DISCONNECT
#define WTS_CONSOLE_DISCONNECT 0x2
#endif
#ifndef WTS_REMOTE_DISCONNECT
#define WTS_REMOTE_DISCONNECT 0x4
#endif
#ifndef WTS_SESSION_LOCK
#define WTS_SESSION_LOCK 0x7
#endif

/*
 * Print a modal (Really Bad) message box and perform a fatal exit.
 */
void modalfatalbox(const char *fmt, ...)
{
    va_list ap;
    char *buf;

    va_start(ap, fmt);
    buf = dupvprintf(fmt, ap);
    va_end(ap);
    MessageBox(traywindow, buf, "Pageant Fatal Error",
               MB_SYSTEMMODAL | MB_ICONERROR | MB_OK);
    sfree(buf);
    exit(1);
}

struct PassphraseProcStruct {
    bool modal;
    const char *title;     /* if non-NULL, replaces the dialog's title */
    const char *prompt;    /* ... and its first line of text */
    const char *help_topic;
    PageantClientDialogId *dlgid;
    char *passphrase;
    const char *comment;
    char *comment_copy;    /* owned copy of comment, for non-modal dialogs */
    bool offer_webauthn;   /* show the 'unlock with WebAuthn' checkbox */
    bool want_webauthn;    /* initial, and then final, state of it */
};

/*
 * State used to make sure that, if a passphrase we've just supplied
 * to the Pageant core turns out to be wrong, the core's immediate
 * request for another one goes to a passphrase dialog rather than
 * back to WebAuthn.
 */
static struct {
    bool skip_webauthn;    /* don't try WebAuthn for the next request */
    bool precheck;         /* pre-tick the WebAuthn box in the dialog */
} reprompt;

/* Set while win_add_keyfile is waiting for a WebAuthn operation */
static bool modal_webauthn_active = false;

/*
 * Automatic locking of keys (see pageant_lock_all), configured in the
 * 'Automatic Locking' dialog (saved in the registry) or on the
 * command line.
 */
#define AUTOLOCK_TIMER_ID 1
#define AUTOLOCK_TIMER_PERIOD 5000     /* ms */
#define AUTOLOCK_MAX_TIMES 16
#define AUTOLOCK_MAX_SECS (7UL * 24 * 3600)
#define PAGEANT_REG_SUBKEY "Pageant"

typedef struct AutoLockConfig {
    DWORD idle_secs;          /* no keyboard/mouse input; 0 = off */
    DWORD agent_idle_secs;    /* no key used; 0 = off */
    bool on_screen_lock;      /* Win+L */
    bool on_disconnect;       /* Remote Desktop disconnect, user switch */
    bool on_suspend;          /* sleep or hibernation */
    int times[AUTOLOCK_MAX_TIMES]; /* daily, in minutes after midnight */
    size_t ntimes;
    bool remove_unencryptable; /* delete keys which can't be re-encrypted */
    bool notify;              /* balloon notification when locking */
    bool raise_prompts;       /* unlock prompts always on top */
} AutoLockConfig;

static AutoLockConfig alcfg = {
    .remove_unencryptable = true,
    .notify = true,
    .raise_prompts = true,
};

static ULONGLONG autolock_last_check;  /* local time, in minutes */
static DWORD last_activity_tick;       /* last unlock or key load */
static DWORD last_key_use_tick;        /* ... or use of a key */
static bool idle_locked = false;       /* locked since last activity */
static bool agent_idle_locked = false; /* locked since last key use */
static bool autolock_queued = false;
static HWND autolock_hwnd = NULL;      /* the settings dialog */

static void mark_user_activity(void)
{
    last_activity_tick = last_key_use_tick = GetTickCount();
    idle_locked = agent_idle_locked = false;
}

static void key_used(void)
{
    last_key_use_tick = GetTickCount();
    agent_idle_locked = false;
}

/*
 * Durations are written as a number of minutes, or a number followed
 * by s, m or h. Returns false if the syntax is wrong.
 */
static bool parse_duration(const char *val, DWORD *secs)
{
    char *end;
    while (*val == ' ')
        val++;
    unsigned long n = strtoul(val, &end, 10), mult = 60;
    if (end == val)
        return false;
    while (*end == ' ')
        end++;
    if (*end == 's' || *end == 'S')
        mult = 1, end++;
    else if (*end == 'm' || *end == 'M')
        mult = 60, end++;
    else if (*end == 'h' || *end == 'H')
        mult = 3600, end++;
    while (*end == ' ')
        end++;
    if (*end || n > AUTOLOCK_MAX_SECS / mult)
        return false;
    *secs = n * mult;
    return true;
}

static char *format_duration(DWORD secs)
{
    if (secs % 3600 == 0)
        return dupprintf("%luh", (unsigned long)(secs / 3600));
    if (secs % 60 == 0)
        return dupprintf("%lum", (unsigned long)(secs / 60));
    return dupprintf("%lus", (unsigned long)secs);
}

/*
 * Times of day are written as HH:MM, separated by commas or spaces.
 */
static bool parse_times(const char *val, int *times, size_t *ntimes)
{
    size_t n = 0;
    const char *p = val;
    while (true) {
        while (*p == ' ' || *p == ',' || *p == ';')
            p++;
        if (!*p)
            break;
        unsigned hh, mm;
        int len;
        if (sscanf(p, "%u:%u%n", &hh, &mm, &len) != 2 || hh > 23 ||
            mm > 59 || n >= AUTOLOCK_MAX_TIMES)
            return false;
        p += len;
        if (*p && *p != ' ' && *p != ',' && *p != ';')
            return false;
        times[n++] = hh * 60 + mm;
    }
    *ntimes = n;
    return true;
}

static char *format_times(const int *times, size_t ntimes)
{
    strbuf *sb = strbuf_new();
    for (size_t i = 0; i < ntimes; i++)
        put_fmt(sb, "%s%02d:%02d", i ? ", " : "", times[i] / 60,
                times[i] % 60);
    return strbuf_to_str(sb);
}

static void autolock_load_settings(void)
{
    HKEY key = open_regkey_ro(HKEY_CURRENT_USER, PUTTY_REG_POS,
                              PAGEANT_REG_SUBKEY);
    if (!key)
        return;
    DWORD v;
    if (get_reg_dword(key, "AutoLockIdleSecs", &v) && v <= AUTOLOCK_MAX_SECS)
        alcfg.idle_secs = v;
    if (get_reg_dword(key, "AutoLockAgentIdleSecs", &v) &&
        v <= AUTOLOCK_MAX_SECS)
        alcfg.agent_idle_secs = v;
    if (get_reg_dword(key, "AutoLockOnScreenLock", &v))
        alcfg.on_screen_lock = v;
    if (get_reg_dword(key, "AutoLockOnDisconnect", &v))
        alcfg.on_disconnect = v;
    if (get_reg_dword(key, "AutoLockOnSuspend", &v))
        alcfg.on_suspend = v;
    if (get_reg_dword(key, "AutoLockRemoveUnencryptable", &v))
        alcfg.remove_unencryptable = v;
    if (get_reg_dword(key, "AutoLockNotify", &v))
        alcfg.notify = v;
    if (get_reg_dword(key, "RaiseUnlockPrompts", &v))
        alcfg.raise_prompts = v;
    char *times = get_reg_sz(key, "AutoLockTimes");
    if (times) {
        int t[AUTOLOCK_MAX_TIMES];
        size_t n;
        if (parse_times(times, t, &n)) {
            memcpy(alcfg.times, t, sizeof(t));
            alcfg.ntimes = n;
        }
        sfree(times);
    }
    close_regkey(key);
}

static bool autolock_save_settings(void)
{
    HKEY key = create_regkey(HKEY_CURRENT_USER, PUTTY_REG_POS,
                             PAGEANT_REG_SUBKEY);
    if (!key)
        return false;
    char *times = format_times(alcfg.times, alcfg.ntimes);
    bool ok =
        put_reg_dword(key, "AutoLockIdleSecs", alcfg.idle_secs) &&
        put_reg_dword(key, "AutoLockAgentIdleSecs", alcfg.agent_idle_secs) &&
        put_reg_dword(key, "AutoLockOnScreenLock", alcfg.on_screen_lock) &&
        put_reg_dword(key, "AutoLockOnDisconnect", alcfg.on_disconnect) &&
        put_reg_dword(key, "AutoLockOnSuspend", alcfg.on_suspend) &&
        put_reg_dword(key, "AutoLockRemoveUnencryptable",
                      alcfg.remove_unencryptable) &&
        put_reg_dword(key, "AutoLockNotify", alcfg.notify) &&
        put_reg_dword(key, "RaiseUnlockPrompts", alcfg.raise_prompts) &&
        put_reg_sz(key, "AutoLockTimes", times);
    sfree(times);
    close_regkey(key);
    return ok;
}

/*
 * Bring one of our windows to the user's attention: always on top of
 * other windows, and in the foreground if Windows will let us (it
 * often won't, when the request came from another application, in
 * which case its taskbar button flashes instead).
 */
static void raise_window(HWND hwnd)
{
    if (alcfg.raise_prompts)
        SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    SetForegroundWindow(hwnd);
    if (GetForegroundWindow() != hwnd) {
        FLASHWINFO fwi;
        memset(&fwi, 0, sizeof(fwi));
        fwi.cbSize = sizeof(fwi);
        fwi.hwnd = hwnd;
        fwi.dwFlags = FLASHW_ALL | FLASHW_TIMERNOFG;
        FlashWindowEx(&fwi);
    }
}

static void webauthn_error_box(const char *what, const char *error)
{
    const char *log = webauthn_log_path();
    char *msg = dupprintf("%s\n\n%s%s%s", what, error,
                          log ? "\n\nDetails are logged in " : "",
                          log ? log : "");
    MessageBox(NULL, msg, "Pageant WebAuthn",
               MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
    sfree(msg);
}

/*
 * Dialog-box function for the Licence box.
 */
static INT_PTR CALLBACK LicenceProc(HWND hwnd, UINT msg,
                                    WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
      case WM_INITDIALOG:
        SetDlgItemText(hwnd, IDC_LICENCE_TEXTBOX, LICENCE_TEXT("\r\n\r\n"));
        return 1;
      case WM_COMMAND:
        switch (LOWORD(wParam)) {
          case IDOK:
          case IDCANCEL:
            EndDialog(hwnd, 1);
            return 0;
        }
        return 0;
      case WM_CLOSE:
        EndDialog(hwnd, 1);
        return 0;
    }
    return 0;
}

/*
 * Dialog-box function for the About box.
 */
static INT_PTR CALLBACK AboutProc(HWND hwnd, UINT msg,
                                  WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
      case WM_INITDIALOG: {
        char *buildinfo_text = buildinfo("\r\n");
        char *text = dupprintf(
            "Pageant\r\n\r\n%s\r\n\r\n%s\r\n\r\n%s",
            ver, buildinfo_text,
            "\251 " SHORT_COPYRIGHT_DETAILS ". All rights reserved.");
        sfree(buildinfo_text);
        SetDlgItemText(hwnd, IDC_ABOUT_TEXTBOX, text);
        MakeDlgItemBorderless(hwnd, IDC_ABOUT_TEXTBOX);
        sfree(text);
        return 1;
      }
      case WM_COMMAND:
        switch (LOWORD(wParam)) {
          case IDOK:
          case IDCANCEL:
            aboutbox = NULL;
            DestroyWindow(hwnd);
            return 0;
          case IDC_ABOUT_LICENCE:
            EnableWindow(hwnd, 0);
            DialogBox(hinst, MAKEINTRESOURCE(IDD_LICENCE), hwnd, LicenceProc);
            EnableWindow(hwnd, 1);
            SetActiveWindow(hwnd);
            return 0;
          case IDC_ABOUT_WEBSITE:
            /* Load web browser */
            ShellExecute(hwnd, "open",
                         "https://www.chiark.greenend.org.uk/~sgtatham/putty/",
                         0, 0, SW_SHOWDEFAULT);
            return 0;
        }
        return 0;
      case WM_CLOSE:
        aboutbox = NULL;
        DestroyWindow(hwnd);
        return 0;
    }
    return 0;
}

static HWND modal_passphrase_hwnd = NULL;
static HWND nonmodal_passphrase_hwnd = NULL;

static void ondemand_enrol_done(void *vctx, bool success, const char *error)
{
    if (success)
        keylist_update();
    else if (error)
        webauthn_error_box("Unable to set up WebAuthn unlocking for "
                           "this key.", error);
}

static void end_passphrase_dialog(HWND hwnd, INT_PTR result)
{
    struct PassphraseProcStruct *p = (struct PassphraseProcStruct *)
        GetWindowLongPtr(hwnd, GWLP_USERDATA);

    if (p->modal) {
        EndDialog(hwnd, result);
    } else {
        /*
         * Destroy this passphrase dialog box before passing the
         * results back to the main pageant.c, to avoid re-entrancy
         * issues.
         *
         * If we successfully got a passphrase from the user, but it
         * was _wrong_, then pageant_passphrase_request_success will
         * respond by calling back - synchronously - to our
         * ask_passphrase() implementation, which will expect the
         * previous value of nonmodal_passphrase_hwnd to have already
         * been cleaned up.
         */
        SetWindowLongPtr(hwnd, GWLP_USERDATA, (LONG_PTR) NULL);
        DestroyWindow(hwnd);
        nonmodal_passphrase_hwnd = NULL;

        if (result) {
            bool enrol = p->offer_webauthn && p->want_webauthn;

            /* Copy the key blob now, because the core will forget it
             * once we've answered the request. */
            strbuf *blob = enrol ? strbuf_dup(
                pageant_passphrase_request_key(p->dlgid)) : NULL;

            /* If this passphrase is wrong, ask again with a dialog
             * (not with WebAuthn), keeping the checkbox state. */
            reprompt.skip_webauthn = true;
            reprompt.precheck = enrol;
            bool decrypted = pageant_passphrase_request_success(
                p->dlgid, ptrlen_from_asciz(p->passphrase));
            reprompt.skip_webauthn = reprompt.precheck = false;
            if (decrypted)
                mark_user_activity();

            char *wa_err;
            if (decrypted && enrol &&
                !webauthn_enroll_start(ptrlen_from_strbuf(blob),
                                       p->comment, p->passphrase,
                                       ondemand_enrol_done, NULL, &wa_err)) {
                webauthn_error_box("Unable to set up WebAuthn unlocking "
                                   "for this key.", wa_err);
                sfree(wa_err);
            }

            if (blob)
                strbuf_free(blob);
        } else {
            pageant_passphrase_request_refused(p->dlgid);
        }

        burnstr(p->passphrase);
        sfree(p->comment_copy);
        sfree(p);
    }
}

/*
 * Remove a control occupying a row of its own from a dialog box,
 * moving all the controls below it up into the space, and shrinking
 * the dialog box to match.
 */
static void dialog_remove_row(HWND hwnd, int id)
{
    HWND item = GetDlgItem(hwnd, id);
    if (!item)
        return;

    RECT ir;
    GetWindowRect(item, &ir);
    MapWindowPoints(NULL, hwnd, (POINT *)&ir, 2);

    int next_top = INT_MAX;
    for (HWND c = GetWindow(hwnd, GW_CHILD); c;
         c = GetWindow(c, GW_HWNDNEXT)) {
        RECT cr;
        GetWindowRect(c, &cr);
        MapWindowPoints(NULL, hwnd, (POINT *)&cr, 2);
        if (c != item && cr.top >= ir.bottom && cr.top < next_top)
            next_top = cr.top;
    }

    DestroyWindow(item);
    if (next_top == INT_MAX)
        return;
    int dy = next_top - ir.top;

    for (HWND c = GetWindow(hwnd, GW_CHILD); c;
         c = GetWindow(c, GW_HWNDNEXT)) {
        RECT cr;
        GetWindowRect(c, &cr);
        MapWindowPoints(NULL, hwnd, (POINT *)&cr, 2);
        if (cr.top >= ir.bottom)
            SetWindowPos(c, NULL, cr.left, cr.top - dy, 0, 0,
                         SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    }

    RECT wr;
    GetWindowRect(hwnd, &wr);
    SetWindowPos(hwnd, NULL, 0, 0, wr.right - wr.left,
                 wr.bottom - wr.top - dy,
                 SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
}

/*
 * Dialog-box function for the passphrase box.
 */
static INT_PTR CALLBACK PassphraseProc(HWND hwnd, UINT msg,
                                       WPARAM wParam, LPARAM lParam)
{
    struct PassphraseProcStruct *p;

    if (msg == WM_INITDIALOG) {
        p = (struct PassphraseProcStruct *) lParam;
        SetWindowLongPtr(hwnd, GWLP_USERDATA, (LONG_PTR) p);
    } else {
        p = (struct PassphraseProcStruct *)
            GetWindowLongPtr(hwnd, GWLP_USERDATA);
    }

    switch (msg) {
      case WM_INITDIALOG: {
        if (p->modal)
            modal_passphrase_hwnd = hwnd;
        if (p->title)
            SetWindowText(hwnd, p->title);
        if (p->prompt)
            SetDlgItemText(hwnd, IDC_PASSPHRASE_STATIC1, p->prompt);

        if (p->offer_webauthn)
            CheckDlgButton(hwnd, IDC_PASSPHRASE_WEBAUTHN,
                           p->want_webauthn ? BST_CHECKED : BST_UNCHECKED);
        else
            dialog_remove_row(hwnd, IDC_PASSPHRASE_WEBAUTHN);

        /*
         * Centre the window.
         */
        RECT rs, rd;
        HWND hw;

        hw = GetDesktopWindow();
        if (GetWindowRect(hw, &rs) && GetWindowRect(hwnd, &rd))
            MoveWindow(hwnd,
                       (rs.right + rs.left + rd.left - rd.right) / 2,
                       (rs.bottom + rs.top + rd.top - rd.bottom) / 2,
                       rd.right - rd.left, rd.bottom - rd.top, true);

        SetForegroundWindow(hwnd);
        SetWindowPos(hwnd, HWND_TOP, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
        if (!p->modal)
            SetActiveWindow(hwnd); /* this won't have happened automatically */
        if (p->comment)
            SetDlgItemText(hwnd, IDC_PASSPHRASE_FINGERPRINT, p->comment);
        burnstr(p->passphrase);
        p->passphrase = dupstr("");
        SetDlgItemText(hwnd, IDC_PASSPHRASE_EDITBOX, p->passphrase);
        if (!p->help_topic || !has_help()) {
            HWND item = GetDlgItem(hwnd, IDHELP);
            if (item)
                DestroyWindow(item);
        }
        return 0;
      }
      case WM_COMMAND:
        switch (LOWORD(wParam)) {
          case IDOK:
            if (p->passphrase) {
                if (p->offer_webauthn)
                    p->want_webauthn = (IsDlgButtonChecked(
                        hwnd, IDC_PASSPHRASE_WEBAUTHN) == BST_CHECKED);
                end_passphrase_dialog(hwnd, 1);
            } else {
                MessageBeep(0);
            }
            return 0;
          case IDCANCEL:
            end_passphrase_dialog(hwnd, 0);
            return 0;
          case IDHELP:
            if (p->help_topic)
                launch_help(hwnd, p->help_topic);
            return 0;
          case IDC_PASSPHRASE_EDITBOX:
            if ((HIWORD(wParam) == EN_CHANGE) && p->passphrase) {
                burnstr(p->passphrase);
                p->passphrase = GetDlgItemText_alloc(
                    hwnd, IDC_PASSPHRASE_EDITBOX);
            }
            return 0;
        }
        return 0;
      case WM_CLOSE:
        end_passphrase_dialog(hwnd, 0);
        return 0;
    }
    return 0;
}

/*
 * Warn about the obsolescent key file format.
 */
void old_keyfile_warning(void)
{
    static const char mbtitle[] = "PuTTY Key File Warning";
    static const char message[] =
        "You are loading an SSH-2 private key which has an\n"
        "old version of the file format. This means your key\n"
        "file is not fully tamperproof. Future versions of\n"
        "PuTTY may stop supporting this private key format,\n"
        "so we recommend you convert your key to the new\n"
        "format.\n"
        "\n"
        "You can perform this conversion by loading the key\n"
        "into PuTTYgen and then saving it again.";

    MessageBox(NULL, message, mbtitle, MB_OK);
}

struct keylist_update_ctx {
    HDC hdc;
    int algbitswidth, algwidth, bitswidth, hashwidth;
    bool enable_remove_controls;
    bool enable_reencrypt_controls;
    bool enable_webauthn_controls;
};

struct keylist_display_data {
    strbuf *alg, *bits, *hash, *comment, *info;
    strbuf *blob;                      /* public key blob */
    int ssh_version;
};

static void keylist_update_callback(
    void *vctx, char **fingerprints, const char *comment, uint32_t ext_flags,
    struct pageant_pubkey *key)
{
    struct keylist_update_ctx *ctx = (struct keylist_update_ctx *)vctx;
    FingerprintType this_type = ssh2_pick_fingerprint(fingerprints, fptype);
    ptrlen fingerprint = ptrlen_from_asciz(fingerprints[this_type]);

    struct keylist_display_data *disp = snew(struct keylist_display_data);
    disp->alg = strbuf_new();
    disp->bits = strbuf_new();
    disp->hash = strbuf_new();
    disp->comment = strbuf_new();
    disp->info = strbuf_new();
    disp->blob = strbuf_dup(ptrlen_from_strbuf(key->blob));
    disp->ssh_version = key->ssh_version;

    /* There is at least one key, so the controls for removing keys
     * should be enabled */
    ctx->enable_remove_controls = true;

    switch (key->ssh_version) {
      case 1: {
        /*
         * Expect the fingerprint to contain two words: bit count and
         * hash.
         */
        put_dataz(disp->alg, "SSH-1");
        put_datapl(disp->bits, ptrlen_get_word(&fingerprint, " "));
        put_datapl(disp->hash, ptrlen_get_word(&fingerprint, " "));
        break;
      }

      case 2: {
        /*
         * Expect the fingerprint to contain three words: algorithm
         * name, bit count, hash.
         */
        const ssh_keyalg *alg = pubkey_blob_to_alg(
            ptrlen_from_strbuf(key->blob));

        ptrlen keytype_word = ptrlen_get_word(&fingerprint, " ");
        if (alg) {
            /* Use our own human-legible algorithm names if available,
             * because they fit better in the space. (Certificate key
             * algorithm names in particular are terribly long.) */
            char *alg_desc = ssh_keyalg_desc(alg);
            put_dataz(disp->alg, alg_desc);
            sfree(alg_desc);
        } else {
            put_datapl(disp->alg, keytype_word);
        }

        ptrlen bits_word = ptrlen_get_word(&fingerprint, " ");
        if (alg && ssh_keyalg_variable_size(alg))
            put_datapl(disp->bits, bits_word);

        put_datapl(disp->hash, ptrlen_get_word(&fingerprint, " "));
      }
    }

    put_dataz(disp->comment, comment);

    SIZE sz;
    if (disp->bits->len) {
        GetTextExtentPoint32(ctx->hdc, disp->alg->s, disp->alg->len, &sz);
        if (ctx->algwidth < sz.cx) ctx->algwidth = sz.cx;
        GetTextExtentPoint32(ctx->hdc, disp->bits->s, disp->bits->len, &sz);
        if (ctx->bitswidth < sz.cx) ctx->bitswidth = sz.cx;
    } else {
        GetTextExtentPoint32(ctx->hdc, disp->alg->s, disp->alg->len, &sz);
        if (ctx->algbitswidth < sz.cx) ctx->algbitswidth = sz.cx;
    }
    GetTextExtentPoint32(ctx->hdc, disp->hash->s, disp->hash->len, &sz);
    if (ctx->hashwidth < sz.cx) ctx->hashwidth = sz.cx;

    if (ext_flags & LIST_EXTENDED_FLAG_HAS_NO_CLEARTEXT_KEY) {
        put_fmt(disp->info, "(encrypted)");
    } else if (ext_flags & LIST_EXTENDED_FLAG_HAS_ENCRYPTED_KEY_FILE) {
        put_fmt(disp->info, "(re-encryptable)");

        /* At least one key can be re-encrypted */
        ctx->enable_reencrypt_controls = true;
    }

    if (key->ssh_version == 2) {
        size_t nwa = webauthn_key_binding_count(
            ptrlen_from_strbuf(key->blob));
        if (nwa == 1)
            put_fmt(disp->info, "%s(WebAuthn)", disp->info->len ? " " : "");
        else if (nwa > 1)
            put_fmt(disp->info, "%s(WebAuthn: %d)",
                    disp->info->len ? " " : "", (int)nwa);
        if (nwa || webauthn_available())
            ctx->enable_webauthn_controls = true;
    }

    /* This list box is owner-drawn but doesn't have LBS_HASSTRINGS,
     * so we can use LB_ADDSTRING to hand the list box our display
     * info pointer */
    SendDlgItemMessage(keylist, IDC_KEYLIST_LISTBOX,
                       LB_ADDSTRING, 0, (LPARAM)disp);
}

/* Column start positions for the list box, in pixels (not dialog units). */
static int colpos_bits, colpos_hash, colpos_comment;

/*
 * Update the visible key list.
 */
void keylist_update(void)
{
    if (keylist) {
        /*
         * Clear the previous list box content and free their display
         * structures.
         */
        {
            int nitems = SendDlgItemMessage(keylist, IDC_KEYLIST_LISTBOX,
                                            LB_GETCOUNT, 0, 0);
            for (int i = 0; i < nitems; i++) {
                struct keylist_display_data *disp =
                    (struct keylist_display_data *)SendDlgItemMessage(
                        keylist, IDC_KEYLIST_LISTBOX, LB_GETITEMDATA, i, 0);
                strbuf_free(disp->alg);
                strbuf_free(disp->bits);
                strbuf_free(disp->hash);
                strbuf_free(disp->comment);
                strbuf_free(disp->info);
                strbuf_free(disp->blob);
                sfree(disp);
            }
        }
        SendDlgItemMessage(keylist, IDC_KEYLIST_LISTBOX,
                           LB_RESETCONTENT, 0, 0);

        char *errmsg;
        struct keylist_update_ctx ctx[1];
        ctx->enable_remove_controls = false;
        ctx->enable_reencrypt_controls = false;
        ctx->enable_webauthn_controls = false;
        ctx->algbitswidth = ctx->algwidth = 0;
        ctx->bitswidth = ctx->hashwidth = 0;
        ctx->hdc = GetDC(keylist);
        SelectObject(ctx->hdc, (HFONT)SendMessage(keylist, WM_GETFONT, 0, 0));
        int status = pageant_enum_keys(keylist_update_callback, ctx, &errmsg);

        SIZE sz;
        GetTextExtentPoint32(ctx->hdc, "MM", 2, &sz);
        int gutter = sz.cx;

        DeleteDC(ctx->hdc);
        colpos_hash = ctx->algwidth + ctx->bitswidth + 2*gutter;
        if (colpos_hash < ctx->algbitswidth + gutter)
            colpos_hash = ctx->algbitswidth + gutter;
        colpos_bits = colpos_hash - ctx->bitswidth - gutter;
        colpos_comment = colpos_hash + ctx->hashwidth + gutter;
        assert(status == PAGEANT_ACTION_OK);
        assert(!errmsg);

        SendDlgItemMessage(keylist, IDC_KEYLIST_LISTBOX,
                           LB_SETCURSEL, (WPARAM) - 1, 0);

        EnableWindow(GetDlgItem(keylist, IDC_KEYLIST_REMOVE),
                     ctx->enable_remove_controls);
        EnableWindow(GetDlgItem(keylist, IDC_KEYLIST_REENCRYPT),
                     ctx->enable_reencrypt_controls);
        EnableWindow(GetDlgItem(keylist, IDC_KEYLIST_WEBAUTHN),
                     ctx->enable_webauthn_controls);
    }
}

/*
 * After a passphrase-protected SSH-2 key has been added to the agent
 * in decrypted form, add its encrypted form too, so that it can be
 * locked again later (by 'Re-encrypt', or automatic locking).
 */
static void keep_encrypted_form(Filename *filename)
{
    if (key_type(filename) != SSH_KEYTYPE_SSH2 ||
        !ppk_encrypted_f(filename, NULL))
        return;
    char *err;
    pageant_add_keyfile(filename, NULL, &err, true);
    sfree(err);
}

static void win_add_keyfile(Filename *filename, bool encrypted)
{
    char *err;
    int ret;
    strbuf *wa_blob = NULL;
    bool wa_offer = false, wa_precheck = false;
    bool loaded = false;

    /*
     * Try loading the key without a passphrase. (Or rather, without a
     * _new_ passphrase; pageant_add_keyfile will take care of trying
     * all the passphrases we've already stored.)
     */
    ret = pageant_add_keyfile(filename, NULL, &err, encrypted);
    if (ret == PAGEANT_ACTION_OK) {
        loaded = true;
        goto done;
    } else if (ret == PAGEANT_ACTION_FAILURE) {
        goto error;
    }

    /*
     * OK, a passphrase is needed, and we've been given the key
     * comment to use in the passphrase prompt.
     *
     * First, if this is an SSH-2 key with stored WebAuthn unlock
     * data, try to recover the passphrase that way.
     */
    if (key_type(filename) == SSH_KEYTYPE_SSH2) {
        const char *loaderr;
        wa_blob = strbuf_new();
        if (!ppk_loadpub_f(filename, NULL, BinarySink_UPCAST(wa_blob),
                           NULL, &loaderr)) {
            strbuf_free(wa_blob);
            wa_blob = NULL;
        }
    }
    if (wa_blob && webauthn_available()) {
        wa_offer = true;

        if (webauthn_key_has_binding(ptrlen_from_strbuf(wa_blob))) {
            char *wa_err;
            modal_webauthn_active = true;
            char *wa_pp = webauthn_unlock_modal(
                ptrlen_from_strbuf(wa_blob), &wa_err);
            modal_webauthn_active = false;

            if (wa_pp) {
                char *err2;
                ret = pageant_add_keyfile(filename, wa_pp, &err2, false);
                burnstr(wa_pp);
                if (ret == PAGEANT_ACTION_OK) {
                    sfree(err2);
                    loaded = true;
                    goto done;
                } else if (ret == PAGEANT_ACTION_FAILURE) {
                    sfree(err);
                    err = err2;
                    goto error;
                }
                /*
                 * The stored passphrase no longer works (perhaps the
                 * key file has been given a new one). Throw away the
                 * stale data for that authenticator, fall back to
                 * asking the user, and suggest re-enrolling.
                 */
                sfree(err2);
                webauthn_discard_last_unlock(ptrlen_from_strbuf(wa_blob));
                wa_precheck = true;
            } else if (wa_err) {
                webauthn_error_box("Unable to unlock this key with "
                                   "WebAuthn. Please enter its passphrase "
                                   "instead.", wa_err);
                sfree(wa_err);
            }
        }
    }

    while (1) {
        INT_PTR dlgret;
        struct PassphraseProcStruct pps;
        pps.modal = true;
        pps.title = pps.prompt = NULL;
        pps.help_topic = NULL;         /* this dialog has no help button */
        pps.dlgid = NULL;
        pps.passphrase = NULL;
        pps.comment = err;
        pps.comment_copy = NULL;
        pps.offer_webauthn = wa_offer;
        pps.want_webauthn = wa_precheck;
        dlgret = DialogBoxParam(
            hinst, MAKEINTRESOURCE(IDD_LOAD_PASSPHRASE),
            NULL, PassphraseProc, (LPARAM) &pps);
        modal_passphrase_hwnd = NULL;

        if (!dlgret) {
            burnstr(pps.passphrase);
            goto done;                 /* operation cancelled */
        }

        assert(pps.passphrase != NULL);

        char *comment = err;
        ret = pageant_add_keyfile(filename, pps.passphrase, &err, false);

        if (ret == PAGEANT_ACTION_OK && wa_offer && pps.want_webauthn) {
            char *wa_err;
            modal_webauthn_active = true;
            bool enrolled = webauthn_enroll_modal(
                ptrlen_from_strbuf(wa_blob), comment, pps.passphrase,
                &wa_err);
            modal_webauthn_active = false;
            if (!enrolled && wa_err)
                webauthn_error_box("The key has been loaded, but WebAuthn "
                                   "unlocking could not be set up for it.",
                                   wa_err);
            sfree(wa_err);
        }

        burnstr(pps.passphrase);
        sfree(comment);
        wa_precheck = pps.want_webauthn;

        if (ret == PAGEANT_ACTION_OK) {
            loaded = true;
            goto done;
        } else if (ret == PAGEANT_ACTION_FAILURE) {
            goto error;
        }
    }

  error:
    message_box(traywindow, err, APPNAME, MB_OK | MB_ICONERROR, false,
                HELPCTXID(errors_cantloadkey));
  done:
    sfree(err);
    if (wa_blob)
        strbuf_free(wa_blob);
    if (loaded) {
        if (!encrypted)
            keep_encrypted_form(filename);
        mark_user_activity();
    }
    return;
}

/*
 * Prompt for a key file to add, and add it.
 */
static void prompt_add_keyfile(bool encrypted)
{
    if (!keypath)
        keypath = filereq_saved_dir_new();

    struct request_multi_file_return *rmf = request_multi_file(
        traywindow, "Select Private Key File", NULL, false,
        keypath, true, FILTER_KEY_FILES);

    if (rmf) {
        for (size_t i = 0; i < rmf->nfilenames; i++)
            win_add_keyfile(rmf->filenames[i], encrypted);
        request_multi_file_free(rmf);

        keylist_update();
        pageant_forget_passphrases();
    }
}

/*
 * Register another WebAuthn authenticator for a key that already has
 * one: recover the passphrase with an existing authenticator, then
 * enrol the new one with it.
 */
/*
 * 'pageant --webauthn-create-passkey': make a Windows Hello passkey on
 * this computer, for a Pageant used over Remote Desktop from here.
 */
static int create_local_passkey_ui(void)
{
    if (webauthn_remote_session()) {
        MessageBox(NULL, "This has to be run on the computer you connect "
                   "from, not in a Remote Desktop session: its point is to "
                   "make the passkey there, locally.",
                   "Pageant WebAuthn", MB_OK | MB_ICONERROR);
        return 1;
    }
    if (!webauthn_available()) {
        MessageBox(NULL, "WebAuthn (Windows Hello) is not available on "
                   "this computer.", "Pageant WebAuthn",
                   MB_OK | MB_ICONERROR);
        return 1;
    }
    if (MessageBox(NULL, "Pageant will now make a Windows Hello passkey "
                   "on this computer, for unlocking keys in a Pageant that "
                   "you use over Remote Desktop from here.\n\n"
                   "Confirm with Windows Hello when asked: once to make "
                   "it, and about 30 seconds later once more to check it. "
                   "If that check fails, Pageant tries a few other ways "
                   "of asking (up to 4), each with one more confirmation; "
                   "if Windows shows an error in between, just close it.",
                   "Pageant WebAuthn",
                   MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
        return 1;

    char *err, *note;
    bool ok = webauthn_create_local_passkey(&err, &note);
    if (ok) {
        const char *log = webauthn_log_path();
        char *msg = dupprintf(
            "Done. This computer now has a Windows Hello passkey for "
            "Pageant, and it gives the hmac-secret value Pageant needs.%s%s"
            "\n\nNow, in the Remote Desktop session, open Pageant's key "
            "list, select the key, press 'WebAuthn...' and choose 'Add an "
            "existing passkey'.%s%s",
            note ? "\n\n" : "", note ? note : "",
            log ? "\n\nDetails are logged in " : "", log ? log : "");
        MessageBox(NULL, msg, "Pageant WebAuthn", MB_OK | MB_ICONINFORMATION);
        sfree(msg);
        sfree(note);
    } else if (err) {
        webauthn_error_box("Unable to make a Windows Hello passkey.", err);
    }
    sfree(err);
    return ok ? 0 : 1;
}

/*
 * Ask for the passphrase of a key in the agent, checking it against
 * the key's encrypted form. Used when adding an authenticator and none
 * of the registered ones is to hand. Returns NULL if the user gives
 * up, or the passphrase can't be checked.
 */
static char *keylist_ask_passphrase(HWND hwnd, ptrlen blob,
                                    const char *comment)
{
    while (1) {
        struct PassphraseProcStruct pps;
        memset(&pps, 0, sizeof(pps));
        pps.modal = true;
        pps.title = "Pageant: Confirm Key Passphrase";
        pps.prompt = "Enter the passphrase of key";
        pps.comment = comment;
        INT_PTR ret = DialogBoxParam(
            hinst, MAKEINTRESOURCE(IDD_LOAD_PASSPHRASE),
            hwnd, PassphraseProc, (LPARAM)&pps);
        modal_passphrase_hwnd = NULL;
        if (!ret) {
            burnstr(pps.passphrase);
            return NULL;
        }

        PageantPassphraseCheck chk =
            pageant_check_key_passphrase(blob, pps.passphrase);
        webauthn_log("add authenticator: typed passphrase is %s",
                     chk == PAGEANT_PP_CORRECT ? "correct" :
                     chk == PAGEANT_PP_WRONG ? "wrong" : "uncheckable");
        switch (chk) {
          case PAGEANT_PP_CORRECT:
            return pps.passphrase;
          case PAGEANT_PP_WRONG:
            burnstr(pps.passphrase);
            MessageBox(hwnd, "Wrong passphrase. Please try again.",
                       "Pageant WebAuthn", MB_OK | MB_ICONERROR);
            continue;
          default:
            burnstr(pps.passphrase);
            MessageBox(hwnd, "Pageant can't check the passphrase of "
                       "this key, because it doesn't hold the key's "
                       "encrypted file.\n\nRemove the key, add its .ppk "
                       "file again, and then add the authenticator.",
                       "Pageant WebAuthn", MB_OK | MB_ICONERROR);
            return NULL;
        }
    }
}

static void keylist_add_authenticator(HWND hwnd, ptrlen blob,
                                      const char *comment, bool existing)
{
    char *intro;
    if (existing) {
        char exe[MAX_PATH];
        DWORD n = GetModuleFileNameA(NULL, exe, sizeof(exe));
        const char *base = "pageant.exe";
        if (n > 0 && n < sizeof(exe)) {
            char *slash = strrchr(exe, '\\');
            base = slash ? slash + 1 : exe;
        }
        intro = dupprintf(
            "This adds a passkey that already exists - such as one made "
            "with Windows Hello on the computer you connect to this one "
            "from by Remote Desktop.\n\n"
            "Use it if adding that computer's Windows Hello with 'Add "
            "another authenticator' fails: a passkey made there locally "
            "can be used over Remote Desktop too. So, once:\n\n"
            "1. Copy this program (%s) to that computer, and run it there "
            "- not in this Remote Desktop window - from a command "
            "prompt:\n\n"
            "        %s --webauthn-create-passkey\n\n"
            "and confirm with Windows Hello (twice).\n\n"
            "2. Then press OK here, and confirm with an authenticator "
            "already registered for this key (or cancel that and type the "
            "key's passphrase). When Windows offers the passkeys for "
            "Pageant, choose 'Pageant passkey (...)' and confirm with "
            "Windows Hello, then once more to check it.", base, base);
    } else {
        intro = dupprintf(
            "To add another authenticator for this key, first confirm with "
            "one that is already registered for it. If none of them is to "
            "hand, cancel the Windows dialog and type the key's passphrase "
            "instead.\n\nWindows will then ask you to register the new one "
            "(a security key, Windows Hello, or a phone).%s",
            webauthn_remote_session() ?
            "\n\nThis is a Remote Desktop session: Windows Hello and phones "
            "of the computer you're connecting from can only be used if "
            "WebAuthn redirection is turned on in its Remote Desktop client "
            "(in mstsc: Local Resources, More..., \"WebAuthn (Windows Hello "
            "or security keys)\"). Otherwise only this computer's own "
            "authenticators are available.\n\nOver Remote Desktop, Windows "
            "will ask you to confirm with the new authenticator up to three "
            "times: Pageant checks that it gives the same answer twice. "
            "If Windows Hello of the computer you're connecting from "
            "can't be added this way, make a passkey there and use 'Add "
            "an existing passkey (Remote Desktop)'." :
            "");
    }
    int answer = MessageBox(hwnd, intro, "Pageant WebAuthn",
                            MB_OKCANCEL | MB_ICONINFORMATION);
    sfree(intro);
    if (answer != IDOK)
        return;

    /* Take copies: the key list (which owns 'blob' and 'comment') can
     * be rebuilt while we wait for WebAuthn, since we pump messages */
    strbuf *blob_copy = strbuf_dup(blob);
    char *comment_copy = dupstr(comment);

    char *err;
    modal_webauthn_active = true;
    EnableWindow(hwnd, FALSE);
    char *pp = webauthn_unlock_modal(ptrlen_from_strbuf(blob_copy), &err);
    if (!pp) {
        /* Cancelled, or none of the registered authenticators could
         * be used: fall back to the passphrase. Knowing that is as
         * good as any authenticator, since it unlocks the key itself. */
        webauthn_log("add authenticator: no registered authenticator "
                     "used; asking for the passphrase");
        if (err) {
            webauthn_error_box("None of the authenticators registered "
                               "for this key could be used. You can type "
                               "the key's passphrase instead.", err);
            sfree(err);
            err = NULL;
        }
        pp = keylist_ask_passphrase(hwnd, ptrlen_from_strbuf(blob_copy),
                                    comment_copy);
        EnableWindow(hwnd, FALSE);     /* DialogBox re-enabled it */
    }
    if (pp) {
        if (existing)
            webauthn_enroll_existing_modal(ptrlen_from_strbuf(blob_copy),
                                           comment_copy, pp, &err);
        else
            webauthn_enroll_modal(ptrlen_from_strbuf(blob_copy),
                                  comment_copy, pp, &err);
        burnstr(pp);
    }
    EnableWindow(hwnd, TRUE);
    SetActiveWindow(hwnd);
    modal_webauthn_active = false;

    if (err) {
        webauthn_error_box("Unable to add a WebAuthn authenticator for "
                           "this key.", err);
        sfree(err);
    }
    strbuf_free(blob_copy);
    sfree(comment_copy);
    keylist_update();
}

/*
 * The menu behind the 'WebAuthn...' button in the key list.
 */
static void keylist_webauthn_menu(HWND hwnd)
{
    enum {
        WAM_ADD = 1, WAM_ADD_EXISTING, WAM_REMOVE_ALL, WAM_HINT, WAM_SHOW_LOG,
        WAM_REMOVE_BASE = 0x100,
    };

    if (modal_passphrase_hwnd || modal_webauthn_active) {
        MessageBeep(MB_ICONERROR);
        return;
    }

    int nsel = SendDlgItemMessage(hwnd, IDC_KEYLIST_LISTBOX,
                                  LB_GETSELCOUNT, 0, 0);
    if (nsel <= 0) {
        MessageBox(hwnd, "Select a key in the list first.",
                   "Pageant WebAuthn", MB_OK | MB_ICONINFORMATION);
        return;
    }
    int *sel = snewn(nsel, int);
    SendDlgItemMessage(hwnd, IDC_KEYLIST_LISTBOX, LB_GETSELITEMS,
                       nsel, (LPARAM)sel);

    struct keylist_display_data **disps =
        snewn(nsel, struct keylist_display_data *);
    int nbound = 0;
    for (int i = 0; i < nsel; i++) {
        disps[i] = (struct keylist_display_data *)SendDlgItemMessage(
            hwnd, IDC_KEYLIST_LISTBOX, LB_GETITEMDATA, sel[i], 0);
        if (disps[i]->ssh_version == 2 &&
            webauthn_key_has_binding(ptrlen_from_strbuf(disps[i]->blob)))
            nbound++;
    }
    sfree(sel);

    HMENU menu = CreatePopupMenu();
    char **labels = NULL;
    size_t nlabels = 0;
    struct keylist_display_data *one = (nsel == 1 ? disps[0] : NULL);

    if (one) {
        if (nbound) {
            AppendMenu(menu, MF_STRING |
                       (webauthn_available() ? MF_ENABLED : MF_GRAYED),
                       WAM_ADD, "&Add another authenticator...");
            AppendMenu(menu, MF_STRING |
                       (webauthn_available() ? MF_ENABLED : MF_GRAYED),
                       WAM_ADD_EXISTING,
                       "Add an &existing passkey (Remote Desktop)...");
            labels = webauthn_list_authenticators(
                ptrlen_from_strbuf(one->blob), &nlabels);
            AppendMenu(menu, MF_SEPARATOR, 0, NULL);
            for (size_t i = 0; i < nlabels; i++) {
                char *text = dupprintf("Remove: %s", labels[i]);
                AppendMenu(menu, MF_STRING, WAM_REMOVE_BASE + i, text);
                sfree(text);
            }
        } else {
            AppendMenu(menu, MF_STRING | MF_GRAYED, WAM_HINT,
                       one->ssh_version == 2 ?
                       "To set up WebAuthn for this key, tick the box in "
                       "its passphrase prompt" :
                       "WebAuthn is not supported for SSH-1 keys");
            if (one->ssh_version == 2)
                AppendMenu(menu, MF_STRING |
                           (webauthn_available() ? MF_ENABLED : MF_GRAYED),
                           WAM_ADD_EXISTING,
                           "Add an &existing passkey (Remote Desktop)...");
        }
    }
    if (nbound) {
        AppendMenu(menu, MF_SEPARATOR, 0, NULL);
        AppendMenu(menu, MF_STRING, WAM_REMOVE_ALL,
                   one ? "Remove all WebAuthn data for this key" :
                   "Remove all WebAuthn data for the selected keys");
    } else if (!one) {
        AppendMenu(menu, MF_STRING | MF_GRAYED, WAM_HINT,
                   "None of the selected keys uses WebAuthn");
    }
    AppendMenu(menu, MF_SEPARATOR, 0, NULL);
    AppendMenu(menu, MF_STRING, WAM_SHOW_LOG, "Show diagnostic &log");

    RECT r;
    GetWindowRect(GetDlgItem(hwnd, IDC_KEYLIST_WEBAUTHN), &r);
    int cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY |
                             TPM_LEFTALIGN | TPM_TOPALIGN | TPM_LEFTBUTTON,
                             r.left, r.bottom, 0, hwnd, NULL);
    DestroyMenu(menu);

    if (cmd == WAM_SHOW_LOG) {
        const char *log = webauthn_log_path();
        if (log && GetFileAttributes(log) != INVALID_FILE_ATTRIBUTES) {
            char *arg = dupprintf("\"%s\"", log);
            ShellExecute(hwnd, "open", "notepad.exe", arg, NULL,
                         SW_SHOWNORMAL);
            sfree(arg);
        } else {
            char *msg = dupprintf("No WebAuthn operations have been "
                                  "logged yet.\n\nThe log will be %s",
                                  log ? log : "(unavailable)");
            MessageBox(hwnd, msg, "Pageant WebAuthn",
                       MB_OK | MB_ICONINFORMATION);
            sfree(msg);
        }
    } else if ((cmd == WAM_ADD || cmd == WAM_ADD_EXISTING) && one) {
        keylist_add_authenticator(hwnd, ptrlen_from_strbuf(one->blob),
                                  one->comment->s, cmd == WAM_ADD_EXISTING);
    } else if (cmd >= WAM_REMOVE_BASE &&
               (size_t)(cmd - WAM_REMOVE_BASE) < nlabels && one) {
        size_t idx = cmd - WAM_REMOVE_BASE;
        char *q = dupprintf("Remove the WebAuthn authenticator\n\n%s\n\n"
                            "from this key?", labels[idx]);
        if (MessageBox(hwnd, q, "Pageant WebAuthn",
                       MB_YESNO | MB_ICONQUESTION) == IDYES)
            webauthn_remove_authenticator(ptrlen_from_strbuf(one->blob),
                                          idx);
        sfree(q);
        keylist_update();
    } else if (cmd == WAM_REMOVE_ALL) {
        if (MessageBox(hwnd, "Forget all the stored WebAuthn unlock data "
                       "for the selected key(s)?\n\nYou will have to type "
                       "the passphrase next time.", "Pageant WebAuthn",
                       MB_YESNO | MB_ICONQUESTION) == IDYES) {
            for (int i = 0; i < nsel; i++)
                if (disps[i]->ssh_version == 2)
                    webauthn_forget_binding(
                        ptrlen_from_strbuf(disps[i]->blob));
        }
        keylist_update();
    }

    if (labels)
        webauthn_free_list(labels, nlabels);
    sfree(disps);
}

/*
 * Dialog-box function for the key list box.
 */
static INT_PTR CALLBACK KeyListProc(HWND hwnd, UINT msg,
                                    WPARAM wParam, LPARAM lParam)
{
    static const struct {
        const char *name;
        FingerprintType value;
    } fptypes[] = {
        {"SHA256", SSH_FPTYPE_SHA256},
        {"MD5", SSH_FPTYPE_MD5},
        {"SHA256 including certificate", SSH_FPTYPE_SHA256_CERT},
        {"MD5 including certificate", SSH_FPTYPE_MD5_CERT},
    };

    switch (msg) {
      case WM_INITDIALOG: {
        /*
         * Centre the window.
         */
        RECT rs, rd;
        HWND hw;

        hw = GetDesktopWindow();
        if (GetWindowRect(hw, &rs) && GetWindowRect(hwnd, &rd))
            MoveWindow(hwnd,
                       (rs.right + rs.left + rd.left - rd.right) / 2,
                       (rs.bottom + rs.top + rd.top - rd.bottom) / 2,
                       rd.right - rd.left, rd.bottom - rd.top, true);

        if (has_help())
            SetWindowLongPtr(hwnd, GWL_EXSTYLE,
                             GetWindowLongPtr(hwnd, GWL_EXSTYLE) |
                             WS_EX_CONTEXTHELP);
        else {
            HWND item = GetDlgItem(hwnd, IDC_KEYLIST_HELP);
            if (item)
                DestroyWindow(item);
        }

        keylist = hwnd;

        int selection = 0;
        for (size_t i = 0; i < lenof(fptypes); i++) {
            SendDlgItemMessage(hwnd, IDC_KEYLIST_FPTYPE, CB_ADDSTRING,
                               0, (LPARAM)fptypes[i].name);
            if (fptype == fptypes[i].value)
                selection = (int)i;
        }
        SendDlgItemMessage(hwnd, IDC_KEYLIST_FPTYPE,
                           CB_SETCURSEL, 0, selection);

        keylist_update();
        return 0;
      }
      case WM_MEASUREITEM: {
        assert(wParam == IDC_KEYLIST_LISTBOX);

        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)lParam;

        /*
         * Our list box is owner-drawn, but we put normal text in it.
         * So the line height is the same as it would normally be,
         * which is 8 dialog units.
         */
        RECT r;
        r.left = r.right = r.top = 0;
        r.bottom = 8;
        MapDialogRect(hwnd, &r);
        mi->itemHeight = r.bottom;

        return 0;
      }
      case WM_DRAWITEM: {
        assert(wParam == IDC_KEYLIST_LISTBOX);

        DRAWITEMSTRUCT *di = (DRAWITEMSTRUCT *)lParam;

        if (di->itemAction == ODA_FOCUS) {
            /* Just toggle the focus rectangle either on or off. This
             * is an XOR-type function, so it's the same call in
             * either case. */
            DrawFocusRect(di->hDC, &di->rcItem);
        } else {
            /* Draw the full text. */
            bool selected = (di->itemState & ODS_SELECTED);
            COLORREF newfg = GetSysColor(
                selected ? COLOR_HIGHLIGHTTEXT : COLOR_WINDOWTEXT);
            COLORREF newbg = GetSysColor(
                selected ? COLOR_HIGHLIGHT : COLOR_WINDOW);
            COLORREF oldfg = SetTextColor(di->hDC, newfg);
            COLORREF oldbg = SetBkColor(di->hDC, newbg);

            HFONT font = (HFONT)SendMessage(hwnd, WM_GETFONT, 0, 0);
            HFONT oldfont = SelectObject(di->hDC, font);

            /* ExtTextOut("") is an easy way to just draw the
             * background rectangle */
            ExtTextOut(di->hDC, di->rcItem.left, di->rcItem.top,
                       ETO_OPAQUE | ETO_CLIPPED, &di->rcItem, "", 0, NULL);

            struct keylist_display_data *disp =
                (struct keylist_display_data *)di->itemData;

            RECT r;

            /* Apparently real list boxes start drawing at x=1, not x=0 */
            r.left = r.top = r.bottom = 0;
            r.right = 1;
            MapDialogRect(hwnd, &r);
            ExtTextOut(di->hDC, di->rcItem.left + r.right, di->rcItem.top,
                       ETO_CLIPPED, &di->rcItem, disp->alg->s,
                       disp->alg->len, NULL);

            if (disp->bits->len) {
                ExtTextOut(di->hDC, di->rcItem.left + r.right + colpos_bits,
                           di->rcItem.top, ETO_CLIPPED, &di->rcItem,
                           disp->bits->s, disp->bits->len, NULL);
            }

            ExtTextOut(di->hDC, di->rcItem.left + r.right + colpos_hash,
                       di->rcItem.top, ETO_CLIPPED, &di->rcItem,
                       disp->hash->s, disp->hash->len, NULL);

            strbuf *sb = strbuf_new();
            put_datapl(sb, ptrlen_from_strbuf(disp->comment));
            if (disp->info->len) {
                put_byte(sb, '\t');
                put_datapl(sb, ptrlen_from_strbuf(disp->info));
            }

            TabbedTextOut(di->hDC, di->rcItem.left + r.right + colpos_comment,
                          di->rcItem.top, sb->s, sb->len, 0, NULL, 0);

            strbuf_free(sb);

            SetTextColor(di->hDC, oldfg);
            SetBkColor(di->hDC, oldbg);
            SelectObject(di->hDC, oldfont);

            if (di->itemState & ODS_FOCUS)
                DrawFocusRect(di->hDC, &di->rcItem);
        }
        return 0;
      }
      case WM_COMMAND:
        switch (LOWORD(wParam)) {
          case IDOK:
          case IDCANCEL:
            keylist = NULL;
            DestroyWindow(hwnd);
            return 0;
          case IDC_KEYLIST_ADDKEY:
          case IDC_KEYLIST_ADDKEY_ENC:
            if (HIWORD(wParam) == BN_CLICKED ||
                HIWORD(wParam) == BN_DOUBLECLICKED) {
                if (modal_passphrase_hwnd) {
                    MessageBeep(MB_ICONERROR);
                    SetForegroundWindow(modal_passphrase_hwnd);
                    break;
                }
                if (modal_webauthn_active) {
                    MessageBeep(MB_ICONERROR);
                    break;
                }
                prompt_add_keyfile(LOWORD(wParam) == IDC_KEYLIST_ADDKEY_ENC);
            }
            return 0;
          case IDC_KEYLIST_WEBAUTHN:
            if (HIWORD(wParam) == BN_CLICKED ||
                HIWORD(wParam) == BN_DOUBLECLICKED)
                keylist_webauthn_menu(hwnd);
            return 0;
          case IDC_KEYLIST_REMOVE:
          case IDC_KEYLIST_REENCRYPT:
            if (HIWORD(wParam) == BN_CLICKED ||
                HIWORD(wParam) == BN_DOUBLECLICKED) {
                int i;
                int rCount, sCount;
                int *selectedArray;

                /* our counter within the array of selected items */
                int itemNum;

                /* get the number of items selected in the list */
                int numSelected = SendDlgItemMessage(
                    hwnd, IDC_KEYLIST_LISTBOX, LB_GETSELCOUNT, 0, 0);

                /* none selected? that was silly */
                if (numSelected == 0) {
                    MessageBeep(0);
                    break;
                }

                /* get item indices in an array */
                selectedArray = snewn(numSelected, int);
                SendDlgItemMessage(hwnd, IDC_KEYLIST_LISTBOX, LB_GETSELITEMS,
                                   numSelected, (WPARAM)selectedArray);

                itemNum = numSelected - 1;
                rCount = pageant_count_ssh1_keys();
                sCount = pageant_count_ssh2_keys();

                /* go through the non-rsakeys until we've covered them all,
                 * and/or we're out of selected items to check. note that
                 * we go *backwards*, to avoid complications from deleting
                 * things hence altering the offset of subsequent items
                 */
                for (i = sCount - 1; (itemNum >= 0) && (i >= 0); i--) {
                    if (selectedArray[itemNum] == rCount + i) {
                        switch (LOWORD(wParam)) {
                          case IDC_KEYLIST_REMOVE:
                            pageant_delete_nth_ssh2_key(i);
                            break;
                          case IDC_KEYLIST_REENCRYPT:
                            pageant_reencrypt_nth_ssh2_key(i);
                            break;
                        }
                        itemNum--;
                    }
                }

                /* do the same for the rsa keys */
                for (i = rCount - 1; (itemNum >= 0) && (i >= 0); i--) {
                    if (selectedArray[itemNum] == i) {
                        switch (LOWORD(wParam)) {
                          case IDC_KEYLIST_REMOVE:
                            pageant_delete_nth_ssh1_key(i);
                            break;
                          case IDC_KEYLIST_REENCRYPT:
                            /* SSH-1 keys can't be re-encrypted */
                            break;
                        }
                        itemNum--;
                    }
                }

                sfree(selectedArray);
                keylist_update();
            }
            return 0;
          case IDC_KEYLIST_HELP:
            if (HIWORD(wParam) == BN_CLICKED ||
                HIWORD(wParam) == BN_DOUBLECLICKED) {
                launch_help(hwnd, WINHELP_CTX_pageant_general);
            }
            return 0;
          case IDC_KEYLIST_FPTYPE:
            if (HIWORD(wParam) == CBN_SELCHANGE) {
                int selection = SendDlgItemMessage(
                    hwnd, IDC_KEYLIST_FPTYPE, CB_GETCURSEL, 0, 0);
                if (selection >= 0 && (size_t)selection < lenof(fptypes)) {
                    fptype = fptypes[selection].value;
                    keylist_update();
                }
            }
            return 0;
        }
        return 0;
      case WM_HELP: {
        int id = ((LPHELPINFO)lParam)->iCtrlId;
        const char *topic = NULL;
        switch (id) {
          case IDC_KEYLIST_LISTBOX:
          case IDC_KEYLIST_FPTYPE:
          case IDC_KEYLIST_FPTYPE_STATIC:
            topic = WINHELP_CTX_pageant_keylist; break;
          case IDC_KEYLIST_ADDKEY: topic = WINHELP_CTX_pageant_addkey; break;
          case IDC_KEYLIST_REMOVE: topic = WINHELP_CTX_pageant_remkey; break;
          case IDC_KEYLIST_ADDKEY_ENC:
          case IDC_KEYLIST_REENCRYPT:
            topic = WINHELP_CTX_pageant_deferred; break;
          case IDC_KEYLIST_WEBAUTHN:
            topic = WINHELP_CTX_pageant_webauthn; break;
        }
        if (topic) {
            launch_help(hwnd, topic);
        } else {
            MessageBeep(0);
        }
        break;
      }
      case WM_CLOSE:
        keylist = NULL;
        DestroyWindow(hwnd);
        return 0;
    }
    return 0;
}

/* Set up a system tray icon */
static BOOL AddTrayIcon(HWND hwnd)
{
    BOOL res;
    NOTIFYICONDATA tnid;
    HICON hicon;

#ifdef NIM_SETVERSION
    tnid.uVersion = 0;
    res = Shell_NotifyIcon(NIM_SETVERSION, &tnid);
#endif

    tnid.cbSize = sizeof(NOTIFYICONDATA);
    tnid.hWnd = hwnd;
    tnid.uID = 1;              /* unique within this systray use */
    tnid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    tnid.uCallbackMessage = WM_SYSTRAY;
    tnid.hIcon = hicon = LoadIcon(hinst, MAKEINTRESOURCE(201));
    strcpy(tnid.szTip, "Pageant (PuTTY authentication agent)");

    res = Shell_NotifyIcon(NIM_ADD, &tnid);

    if (hicon) DestroyIcon(hicon);

    return res;
}

/* Update the saved-sessions menu. */
static void update_sessions(void)
{
    int num_entries;
    HKEY hkey;
    TCHAR buf[MAX_PATH + 1];
    MENUITEMINFO mii;
    strbuf *sb;

    int index_key, index_menu;

    if (!putty_path)
        return;

    if (ERROR_SUCCESS != RegOpenKey(HKEY_CURRENT_USER, PUTTY_REGKEY, &hkey))
        return;

    for (num_entries = GetMenuItemCount(session_menu);
        num_entries > initial_menuitems_count;
        num_entries--)
        RemoveMenu(session_menu, 0, MF_BYPOSITION);

    index_key = 0;
    index_menu = 0;

    sb = strbuf_new();
    while (ERROR_SUCCESS == RegEnumKey(hkey, index_key, buf, MAX_PATH)) {
        if (strcmp(buf, PUTTY_DEFAULT) != 0) {
            strbuf_clear(sb);
            unescape_registry_key(buf, sb);

            memset(&mii, 0, sizeof(mii));
            mii.cbSize = sizeof(mii);
            mii.fMask = MIIM_TYPE | MIIM_STATE | MIIM_ID;
            mii.fType = MFT_STRING;
            mii.fState = MFS_ENABLED;
            mii.wID = (index_menu * 16) + IDM_SESSIONS_BASE;
            mii.dwTypeData = sb->s;
            InsertMenuItem(session_menu, index_menu, true, &mii);
            index_menu++;
        }
        index_key++;
    }
    strbuf_free(sb);

    RegCloseKey(hkey);

    if (index_menu == 0) {
        mii.cbSize = sizeof(mii);
        mii.fMask = MIIM_TYPE | MIIM_STATE;
        mii.fType = MFT_STRING;
        mii.fState = MFS_GRAYED;
        mii.dwTypeData = _T("(No sessions)");
        InsertMenuItem(session_menu, index_menu, true, &mii);
    }
}

/*
 * Versions of Pageant prior to 0.61 expected this SID on incoming
 * communications. For backwards compatibility, and more particularly
 * for compatibility with derived works of PuTTY still using the old
 * Pageant client code, we accept it as an alternative to the one
 * returned from get_user_sid().
 */
PSID get_default_sid(void)
{
    HANDLE proc = NULL;
    DWORD sidlen;
    PSECURITY_DESCRIPTOR psd = NULL;
    PSID sid = NULL, copy = NULL, ret = NULL;

    if ((proc = OpenProcess(MAXIMUM_ALLOWED, false,
                            GetCurrentProcessId())) == NULL)
        goto cleanup;

    if (p_GetSecurityInfo(proc, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
                          &sid, NULL, NULL, NULL, &psd) != ERROR_SUCCESS)
        goto cleanup;

    sidlen = GetLengthSid(sid);

    copy = (PSID)smalloc(sidlen);

    if (!CopySid(sidlen, copy, sid))
        goto cleanup;

    /* Success. Move sid into the return value slot, and null it out
     * to stop the cleanup code freeing it. */
    ret = copy;
    copy = NULL;

  cleanup:
    if (proc != NULL)
        CloseHandle(proc);
    if (psd != NULL)
        LocalFree(psd);
    if (copy != NULL)
        sfree(copy);

    return ret;
}

struct WmCopydataTransaction {
    char *length, *body;
    size_t bodysize, bodylen;
    HANDLE ev_msg_ready, ev_reply_ready;
} wmct;

static struct PageantClient wmcpc;

static void wm_copydata_got_msg(void *vctx)
{
    pageant_handle_msg(&wmcpc, NULL, make_ptrlen(wmct.body, wmct.bodylen));
}

static void wm_copydata_got_response(
    PageantClient *pc, PageantClientRequestId *reqid, ptrlen response)
{
    if (response.len > wmct.bodysize) {
        /* Output would overflow message buffer. Replace with a
         * failure message. */
        static const unsigned char failure[] = { SSH_AGENT_FAILURE };
        response = make_ptrlen(failure, lenof(failure));
        assert(response.len <= wmct.bodysize);
    }

    PUT_32BIT_MSB_FIRST(wmct.length, response.len);
    memcpy(wmct.body, response.ptr, response.len);

    SetEvent(wmct.ev_reply_ready);
}

static void create_ondemand_passphrase_dialog(PageantClientDialogId *dlgid,
                                              const char *comment,
                                              bool precheck_webauthn)
{
    /* Pageant core should be serialising requests, so we never expect
     * a passphrase prompt to exist already at this point */
    assert(!nonmodal_passphrase_hwnd);

    struct PassphraseProcStruct *pps = snew(struct PassphraseProcStruct);
    pps->modal = false;
    pps->title = pps->prompt = NULL;
    pps->help_topic = WINHELP_CTX_pageant_deferred;
    pps->dlgid = dlgid;
    pps->passphrase = NULL;
    pps->comment_copy = dupstr(comment);
    pps->comment = pps->comment_copy;
    pps->offer_webauthn = webauthn_available();
    pps->want_webauthn = precheck_webauthn;

    nonmodal_passphrase_hwnd = CreateDialogParam(
        hinst, MAKEINTRESOURCE(IDD_ONDEMAND_PASSPHRASE),
        NULL, PassphraseProc, (LPARAM)pps);
    if (alcfg.raise_prompts)
        SetWindowPos(nonmodal_passphrase_hwnd, HWND_TOPMOST, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);

    /*
     * Try to put this passphrase prompt into the foreground.
     *
     * This will probably not succeed in giving it the actual keyboard
     * focus, because Windows is quite opposed to applications being
     * able to suddenly steal the focus on their own initiative.
     *
     * That makes sense in a lot of situations, as a defensive
     * measure. If you were about to type a password or other secret
     * data into the window you already had focused, and some
     * malicious app stole the focus, it might manage to trick you
     * into typing your secrets into _it_ instead.
     *
     * In this case it's possible to regard the same defensive measure
     * as counterproductive, because the effect if we _do_ steal focus
     * is that you type something into our passphrase prompt that
     * isn't the passphrase, and we fail to decrypt the key, and no
     * harm is done. Whereas the effect of the user wrongly _assuming_
     * the new passphrase prompt has the focus is much worse: now you
     * type your highly secret passphrase into some other window you
     * didn't mean to trust with that information - such as the
     * agent-forwarded PuTTY in which you just ran an ssh command,
     * which the _whole point_ was to avoid telling your passphrase to!
     *
     * On the other hand, I'm sure _every_ application author can come
     * up with an argument for why they think _they_ should be allowed
     * to steal the focus. Probably most of them include the claim
     * that no harm is done if their application receives data
     * intended for something else, and of course that's not always
     * true!
     *
     * In any case, I don't know of anything I can do about it, or
     * anything I _should_ do about it if I could. If anyone thinks
     * they can improve on all this, patches are welcome.
     */
    SetForegroundWindow(nonmodal_passphrase_hwnd);
}

/*
 * State for an on-demand decryption request which we're trying to
 * satisfy using WebAuthn, before resorting to a passphrase dialog.
 */
typedef struct OndemandWebAuthn {
    PageantClientDialogId *dlgid;
    char *comment;
    HWND hwnd;                         /* our 'Unlocking Key' window */
    enum { OW_WAITING, OW_USE_PASSPHRASE, OW_REFUSE } choice;
} OndemandWebAuthn;

static HWND ondemand_webauthn_hwnd = NULL;

/*
 * Dialog procedure for the window we show while waiting for WebAuthn
 * to unlock a key on demand. It says which key is wanted, and serves
 * as the parent of the Windows WebAuthn dialog; its buttons let the
 * user type the passphrase instead, or refuse.
 */
static INT_PTR CALLBACK OndemandWebAuthnProc(HWND hwnd, UINT msg,
                                             WPARAM wParam, LPARAM lParam)
{
    OndemandWebAuthn *ow;
    if (msg == WM_INITDIALOG) {
        ow = (OndemandWebAuthn *)lParam;
        SetWindowLongPtr(hwnd, GWLP_USERDATA, (LONG_PTR)ow);
    } else {
        ow = (OndemandWebAuthn *)GetWindowLongPtr(hwnd, GWLP_USERDATA);
    }

    switch (msg) {
      case WM_INITDIALOG: {
        SetDlgItemText(hwnd, IDC_WAREQ_KEY, ow->comment);
        RECT rs, rd;
        if (GetWindowRect(GetDesktopWindow(), &rs) &&
            GetWindowRect(hwnd, &rd))
            MoveWindow(hwnd,
                       (rs.right + rs.left + rd.left - rd.right) / 2,
                       (rs.bottom + rs.top + rd.top - rd.bottom) / 2,
                       rd.right - rd.left, rd.bottom - rd.top, true);
        return 0;
      }
      case WM_COMMAND:
        switch (LOWORD(wParam)) {
          case IDC_WAREQ_PASSPHRASE:
            if (ow && ow->choice == OW_WAITING) {
                webauthn_log("user pressed 'Enter passphrase instead'");
                ow->choice = OW_USE_PASSPHRASE;
                webauthn_cancel();
            }
            return 0;
          case IDCANCEL:
            if (ow && ow->choice == OW_WAITING) {
                webauthn_log("user refused the request in Pageant's "
                             "'Unlocking Key' window");
                ow->choice = OW_REFUSE;
                webauthn_cancel();
            }
            return 0;
        }
        return 0;
      case WM_CLOSE:
        if (ow && ow->choice == OW_WAITING) {
            webauthn_log("user closed Pageant's 'Unlocking Key' window");
            ow->choice = OW_REFUSE;
            webauthn_cancel();
        }
        return 0;
    }
    return 0;
}

static void ondemand_webauthn_done(void *vctx, const char *passphrase,
                                   const char *error)
{
    OndemandWebAuthn *ow = (OndemandWebAuthn *)vctx;

    if (ow->hwnd) {
        SetWindowLongPtr(ow->hwnd, GWLP_USERDATA, (LONG_PTR)NULL);
        DestroyWindow(ow->hwnd);
        ow->hwnd = ondemand_webauthn_hwnd = NULL;
    }

    if (ow->choice == OW_REFUSE) {
        pageant_passphrase_request_refused(ow->dlgid);
    } else if (passphrase) {
        /*
         * If the stored passphrase turns out to be out of date, the
         * core will ask again, and then we want a dialog box, with
         * re-enrolling suggested, and to throw away the stale data.
         */
        strbuf *blob = strbuf_dup(pageant_passphrase_request_key(ow->dlgid));
        reprompt.skip_webauthn = true;
        reprompt.precheck = true;
        bool decrypted = pageant_passphrase_request_success(
            ow->dlgid, ptrlen_from_asciz(passphrase));
        reprompt.skip_webauthn = reprompt.precheck = false;
        webauthn_log("agent request: key %s", decrypted ? "decrypted" :
                     "NOT decrypted by the stored passphrase (stale?)");
        if (decrypted)
            mark_user_activity();
        if (!decrypted && nonmodal_passphrase_hwnd) {
            webauthn_discard_last_unlock(ptrlen_from_strbuf(blob));
            keylist_update();
        }
        strbuf_free(blob);
    } else {
        /* Cancelled or failed: fall back to asking for the passphrase */
        webauthn_log("agent request: falling back to the passphrase "
                     "dialog");
        if (error && ow->choice != OW_USE_PASSPHRASE)
            webauthn_error_box("Unable to unlock this key with WebAuthn. "
                               "Please enter its passphrase instead.",
                               error);
        create_ondemand_passphrase_dialog(ow->dlgid, ow->comment, false);
    }

    sfree(ow->comment);
    sfree(ow);
}

static bool ask_passphrase_common(PageantClientDialogId *dlgid,
                                  const char *comment)
{
    bool skip_webauthn = reprompt.skip_webauthn;
    bool precheck = reprompt.precheck;
    reprompt.skip_webauthn = reprompt.precheck = false;

    if (!skip_webauthn) {
        ptrlen key = pageant_passphrase_request_key(dlgid);
        if (webauthn_key_has_binding(key) && webauthn_available() &&
            !webauthn_busy()) {
            OndemandWebAuthn *ow = snew(OndemandWebAuthn);
            ow->dlgid = dlgid;
            ow->comment = dupstr(comment);
            ow->choice = OW_WAITING;
            webauthn_log("agent request needs key \"%s\": trying WebAuthn",
                         comment);
            ow->hwnd = !alcfg.raise_prompts ? NULL : CreateDialogParam(
                hinst, MAKEINTRESOURCE(IDD_ONDEMAND_WEBAUTHN), NULL,
                OndemandWebAuthnProc, (LPARAM)ow);
            if (ow->hwnd)
                raise_window(ow->hwnd);
            if (webauthn_unlock_start(key, ow->hwnd,
                                      ondemand_webauthn_done, ow)) {
                ondemand_webauthn_hwnd = ow->hwnd;
                return true;
            }
            if (ow->hwnd)
                DestroyWindow(ow->hwnd);
            sfree(ow->comment);
            sfree(ow);
        }
    }

    create_ondemand_passphrase_dialog(dlgid, comment, precheck);
    return true;
}

static bool wm_copydata_ask_passphrase(
    PageantClient *pc, PageantClientDialogId *dlgid, const char *comment)
{
    return ask_passphrase_common(dlgid, comment);
}

static const PageantClientVtable wmcpc_vtable = {
    .log = NULL, /* no logging in this client */
    .got_response = wm_copydata_got_response,
    .ask_passphrase = wm_copydata_ask_passphrase,
};

static char *answer_filemapping_message(const char *mapname)
{
    HANDLE maphandle = INVALID_HANDLE_VALUE;
    void *mapaddr = NULL;
    char *err = NULL;
    size_t mapsize;
    unsigned msglen;

    PSID mapsid = NULL;
    PSID expectedsid = NULL;
    PSID expectedsid_bc = NULL;
    PSECURITY_DESCRIPTOR psd = NULL;

    wmct.length = wmct.body = NULL;

#ifdef DEBUG_IPC
    debug("mapname = \"%s\"\n", mapname);
#endif

    maphandle = OpenFileMapping(FILE_MAP_ALL_ACCESS, false, mapname);
    if (maphandle == NULL || maphandle == INVALID_HANDLE_VALUE) {
        err = dupprintf("OpenFileMapping(\"%s\"): %s",
                        mapname, win_strerror(GetLastError()));
        goto cleanup;
    }

#ifdef DEBUG_IPC
    debug("maphandle = %p\n", maphandle);
#endif

    if (should_have_security()) {
        DWORD retd;

        if ((expectedsid = get_user_sid()) == NULL) {
            err = dupstr("unable to get user SID");
            goto cleanup;
        }

        if ((expectedsid_bc = get_default_sid()) == NULL) {
            err = dupstr("unable to get default SID");
            goto cleanup;
        }

        if ((retd = p_GetSecurityInfo(
                 maphandle, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
                 &mapsid, NULL, NULL, NULL, &psd) != ERROR_SUCCESS)) {
            err = dupprintf("unable to get owner of file mapping: "
                            "GetSecurityInfo returned: %s",
                            win_strerror(retd));
            goto cleanup;
        }

#ifdef DEBUG_IPC
        {
            LPTSTR ours, ours2, theirs;
            ConvertSidToStringSid(mapsid, &theirs);
            ConvertSidToStringSid(expectedsid, &ours);
            ConvertSidToStringSid(expectedsid_bc, &ours2);
            debug("got sids:\n  oursnew=%s\n  oursold=%s\n"
                  "  theirs=%s\n", ours, ours2, theirs);
            LocalFree(ours);
            LocalFree(ours2);
            LocalFree(theirs);
        }
#endif

        if (!EqualSid(mapsid, expectedsid) &&
            !EqualSid(mapsid, expectedsid_bc)) {
            err = dupstr("wrong owning SID of file mapping");
            goto cleanup;
        }
    } else {
#ifdef DEBUG_IPC
        debug("security APIs not present\n");
#endif
    }

    mapaddr = MapViewOfFile(maphandle, FILE_MAP_WRITE, 0, 0, 0);
    if (!mapaddr) {
        err = dupprintf("unable to obtain view of file mapping: %s",
                        win_strerror(GetLastError()));
        goto cleanup;
    }

#ifdef DEBUG_IPC
    debug("mapped address = %p\n", mapaddr);
#endif

    {
        MEMORY_BASIC_INFORMATION mbi;
        size_t mbiSize = VirtualQuery(mapaddr, &mbi, sizeof(mbi));
        if (mbiSize == 0) {
            err = dupprintf("unable to query view of file mapping: %s",
                            win_strerror(GetLastError()));
            goto cleanup;
        }
        if (mbiSize < (offsetof(MEMORY_BASIC_INFORMATION, RegionSize) +
                       sizeof(mbi.RegionSize))) {
            err = dupstr("VirtualQuery returned too little data to get "
                         "region size");
            goto cleanup;
        }

        mapsize = mbi.RegionSize;
    }
#ifdef DEBUG_IPC
    debug("region size = %"SIZEu"\n", mapsize);
#endif
    if (mapsize < 5) {
        err = dupstr("mapping smaller than smallest possible request");
        goto cleanup;
    }

    wmct.length = (char *)mapaddr;
    msglen = GET_32BIT_MSB_FIRST(wmct.length);

#ifdef DEBUG_IPC
    debug("msg length=%08x, msg type=%02x\n",
          msglen, (unsigned)((unsigned char *) mapaddr)[4]);
#endif

    wmct.body = wmct.length + 4;
    wmct.bodysize = mapsize - 4;

    if (msglen > wmct.bodysize) {
        /* Incoming length field is too large. Emit a failure response
         * without even trying to handle the request.
         *
         * (We know this must fit, because we checked mapsize >= 5
         * above.) */
        PUT_32BIT_MSB_FIRST(wmct.length, 1);
        *wmct.body = SSH_AGENT_FAILURE;
    } else {
        wmct.bodylen = msglen;
        SetEvent(wmct.ev_msg_ready);
        WaitForSingleObject(wmct.ev_reply_ready, INFINITE);
    }

  cleanup:
    /* expectedsid has the lifetime of the program, so we don't free it */
    sfree(expectedsid_bc);
    if (psd)
        LocalFree(psd);
    if (mapaddr)
        UnmapViewOfFile(mapaddr);
    if (maphandle != NULL && maphandle != INVALID_HANDLE_VALUE)
        CloseHandle(maphandle);
    return err;
}

static void create_keylist_window(void)
{
    if (keylist)
        return;

    keylist = CreateDialog(hinst, MAKEINTRESOURCE(IDD_KEYLIST),
                           NULL, KeyListProc);
    ShowWindow(keylist, SW_SHOWNORMAL);
}

/* The current local time, in minutes since some fixed epoch */
static ULONGLONG local_minutes_now(void)
{
    SYSTEMTIME st;
    FILETIME ft;
    GetLocalTime(&st);
    SystemTimeToFileTime(&st, &ft);
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return u.QuadPart / (10000000ULL * 60);
}

static void tray_notify(const char *text)
{
    NOTIFYICONDATA tnid;
    memset(&tnid, 0, sizeof(tnid));
    tnid.cbSize = sizeof(NOTIFYICONDATA);
    tnid.hWnd = traywindow;
    tnid.uID = 1;
    tnid.uFlags = NIF_INFO;
    tnid.dwInfoFlags = NIIF_INFO;
    strncpy(tnid.szInfoTitle, "Pageant", sizeof(tnid.szInfoTitle) - 1);
    strncpy(tnid.szInfo, text, sizeof(tnid.szInfo) - 1);
    Shell_NotifyIcon(NIM_MODIFY, &tnid);
}

static void autolock_do(void *ctx)
{
    const char *reason = (const char *)ctx;
    int n_locked, n_deleted;

    autolock_queued = false;
    pageant_lock_all(alcfg.remove_unencryptable, &n_locked, &n_deleted);
    idle_locked = agent_idle_locked = true;
    keylist_update();

    if (alcfg.notify && (n_locked || n_deleted)) {
        char *msg;
        if (n_deleted)
            msg = dupprintf("%s: %d key%s locked, %d removed.", reason,
                            n_locked, n_locked == 1 ? "" : "s", n_deleted);
        else
            msg = dupprintf("%s: %d key%s locked.", reason, n_locked,
                            n_locked == 1 ? "" : "s");
        tray_notify(msg);
        sfree(msg);
    }
}

/*
 * Ask for the keys to be locked. Rather than doing it there and then
 * (we might be inside some modal loop which has the key list in use),
 * this queues a toplevel callback, which is only run from the main
 * event loop.
 */
static void autolock_request(const char *reason)
{
    if (!autolock_queued) {
        autolock_queued = true;
        queue_toplevel_callback(autolock_do, (void *)reason);
    }
}

/* Called every few seconds from a window timer. */
static void autolock_tick(void)
{
    DWORD now = GetTickCount();

    if (alcfg.idle_secs) {
        /*
         * The session counts as idle if there has been no keyboard or
         * mouse input for long enough. Unlocking a key also counts as
         * activity, since it may have been done with a fingerprint or
         * a security key without touching the keyboard.
         */
        LASTINPUTINFO lii;
        lii.cbSize = sizeof(lii);
        if (GetLastInputInfo(&lii)) {
            DWORD idle_input = now - lii.dwTime;
            DWORD idle_unlock = now - last_activity_tick;
            DWORD idle = idle_input < idle_unlock ? idle_input : idle_unlock;
            if (idle / 1000 >= alcfg.idle_secs) {
                if (!idle_locked) {
                    idle_locked = true;
                    autolock_request("No keyboard or mouse input");
                }
            } else {
                idle_locked = false;
            }
        }
    }

    if (alcfg.agent_idle_secs) {
        if ((now - last_key_use_tick) / 1000 >= alcfg.agent_idle_secs) {
            if (!agent_idle_locked) {
                agent_idle_locked = true;
                autolock_request("No key used");
            }
        }
    }

    /*
     * Lock if one of the configured times of day has passed since the
     * last check (which also catches the case where the machine was
     * asleep at the time).
     */
    ULONGLONG lnow = local_minutes_now();
    ULONGLONG midnight = lnow - lnow % 1440;
    for (size_t i = 0; i < alcfg.ntimes; i++) {
        ULONGLONG t = midnight + alcfg.times[i];
        if (t > lnow)
            t -= 1440;
        if (t > autolock_last_check)
            autolock_request("Scheduled time");
    }
    autolock_last_check = lnow;
}

/*
 * The Automatic Locking settings dialog.
 */
static void autolock_dlg_enable(HWND hwnd)
{
    EnableWindow(GetDlgItem(hwnd, IDC_AL_IDLE_EDIT),
                 IsDlgButtonChecked(hwnd, IDC_AL_IDLE) == BST_CHECKED);
    EnableWindow(GetDlgItem(hwnd, IDC_AL_AGENTIDLE_EDIT),
                 IsDlgButtonChecked(hwnd, IDC_AL_AGENTIDLE) == BST_CHECKED);
    EnableWindow(GetDlgItem(hwnd, IDC_AL_TIMES_EDIT),
                 IsDlgButtonChecked(hwnd, IDC_AL_TIMES) == BST_CHECKED);
}

static void autolock_dlg_set_duration(HWND hwnd, int checkid, int editid,
                                      DWORD secs, DWORD dflt)
{
    CheckDlgButton(hwnd, checkid, secs ? BST_CHECKED : BST_UNCHECKED);
    char *text = format_duration(secs ? secs : dflt);
    SetDlgItemText(hwnd, editid, text);
    sfree(text);
}

static bool autolock_dlg_get_duration(HWND hwnd, int checkid, int editid,
                                      const char *what, DWORD *secs)
{
    if (IsDlgButtonChecked(hwnd, checkid) != BST_CHECKED) {
        *secs = 0;
        return true;
    }
    char *text = GetDlgItemText_alloc(hwnd, editid);
    bool ok = parse_duration(text, secs) && *secs > 0;
    sfree(text);
    if (!ok) {
        char *msg = dupprintf("Please enter a duration for '%s', such as "
                              "30 (minutes), 90s, 45m or 2h, of at most a "
                              "week.", what);
        MessageBox(hwnd, msg, "Pageant: Invalid Setting",
                   MB_OK | MB_ICONERROR);
        sfree(msg);
        SetFocus(GetDlgItem(hwnd, editid));
    }
    return ok;
}

static INT_PTR CALLBACK AutoLockProc(HWND hwnd, UINT msg,
                                     WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
      case WM_INITDIALOG: {
        autolock_dlg_set_duration(hwnd, IDC_AL_IDLE, IDC_AL_IDLE_EDIT,
                                  alcfg.idle_secs, 3600);
        autolock_dlg_set_duration(hwnd, IDC_AL_AGENTIDLE,
                                  IDC_AL_AGENTIDLE_EDIT,
                                  alcfg.agent_idle_secs, 3600);
        CheckDlgButton(hwnd, IDC_AL_SCREENLOCK, alcfg.on_screen_lock ?
                       BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hwnd, IDC_AL_DISCONNECT, alcfg.on_disconnect ?
                       BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hwnd, IDC_AL_SUSPEND, alcfg.on_suspend ?
                       BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hwnd, IDC_AL_TIMES, alcfg.ntimes ?
                       BST_CHECKED : BST_UNCHECKED);
        {
            char *times = alcfg.ntimes ?
                format_times(alcfg.times, alcfg.ntimes) : dupstr("23:00");
            SetDlgItemText(hwnd, IDC_AL_TIMES_EDIT, times);
            sfree(times);
        }
        CheckRadioButton(hwnd, IDC_AL_REMOVE, IDC_AL_KEEP,
                         alcfg.remove_unencryptable ?
                         IDC_AL_REMOVE : IDC_AL_KEEP);
        CheckDlgButton(hwnd, IDC_AL_NOTIFY, alcfg.notify ?
                       BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(hwnd, IDC_AL_RAISE, alcfg.raise_prompts ?
                       BST_CHECKED : BST_UNCHECKED);
        autolock_dlg_enable(hwnd);
        if (!has_help()) {
            HWND item = GetDlgItem(hwnd, IDHELP);
            if (item)
                DestroyWindow(item);
        }
        RECT rs, rd;
        if (GetWindowRect(GetDesktopWindow(), &rs) &&
            GetWindowRect(hwnd, &rd))
            MoveWindow(hwnd,
                       (rs.right + rs.left + rd.left - rd.right) / 2,
                       (rs.bottom + rs.top + rd.top - rd.bottom) / 2,
                       rd.right - rd.left, rd.bottom - rd.top, true);
        return 1;
      }
      case WM_COMMAND:
        switch (LOWORD(wParam)) {
          case IDC_AL_IDLE:
          case IDC_AL_AGENTIDLE:
          case IDC_AL_TIMES:
            autolock_dlg_enable(hwnd);
            return 0;
          case IDOK: {
            AutoLockConfig cfg = alcfg;
            if (!autolock_dlg_get_duration(
                    hwnd, IDC_AL_IDLE, IDC_AL_IDLE_EDIT,
                    "no keyboard or mouse input", &cfg.idle_secs) ||
                !autolock_dlg_get_duration(
                    hwnd, IDC_AL_AGENTIDLE, IDC_AL_AGENTIDLE_EDIT,
                    "no key has been used", &cfg.agent_idle_secs))
                return 0;
            cfg.ntimes = 0;
            if (IsDlgButtonChecked(hwnd, IDC_AL_TIMES) == BST_CHECKED) {
                char *text = GetDlgItemText_alloc(hwnd, IDC_AL_TIMES_EDIT);
                bool ok = parse_times(text, cfg.times, &cfg.ntimes) &&
                    cfg.ntimes > 0;
                sfree(text);
                if (!ok) {
                    MessageBox(hwnd, "Please enter one or more times of "
                               "day in 24-hour HH:MM format, separated by "
                               "commas (for example: 13:00, 23:00).",
                               "Pageant: Invalid Setting",
                               MB_OK | MB_ICONERROR);
                    SetFocus(GetDlgItem(hwnd, IDC_AL_TIMES_EDIT));
                    return 0;
                }
            }
            cfg.on_screen_lock = IsDlgButtonChecked(
                hwnd, IDC_AL_SCREENLOCK) == BST_CHECKED;
            cfg.on_disconnect = IsDlgButtonChecked(
                hwnd, IDC_AL_DISCONNECT) == BST_CHECKED;
            cfg.on_suspend = IsDlgButtonChecked(
                hwnd, IDC_AL_SUSPEND) == BST_CHECKED;
            cfg.remove_unencryptable = IsDlgButtonChecked(
                hwnd, IDC_AL_REMOVE) == BST_CHECKED;
            cfg.notify = IsDlgButtonChecked(
                hwnd, IDC_AL_NOTIFY) == BST_CHECKED;
            cfg.raise_prompts = IsDlgButtonChecked(
                hwnd, IDC_AL_RAISE) == BST_CHECKED;

            alcfg = cfg;
            /* Start all the inactivity periods afresh */
            mark_user_activity();
            autolock_last_check = local_minutes_now();
            if (!autolock_save_settings())
                MessageBox(hwnd, "Unable to save the settings in the "
                           "registry. They will apply until Pageant "
                           "exits.", "Pageant", MB_OK | MB_ICONWARNING);
            autolock_hwnd = NULL;
            DestroyWindow(hwnd);
            return 0;
          }
          case IDCANCEL:
            autolock_hwnd = NULL;
            DestroyWindow(hwnd);
            return 0;
          case IDHELP:
            launch_help(hwnd, WINHELP_CTX_pageant_autolock);
            return 0;
        }
        return 0;
      case WM_CLOSE:
        autolock_hwnd = NULL;
        DestroyWindow(hwnd);
        return 0;
    }
    return 0;
}

static void show_autolock_dialog(void)
{
    if (!autolock_hwnd)
        autolock_hwnd = CreateDialog(hinst, MAKEINTRESOURCE(IDD_AUTOLOCK),
                                     NULL, AutoLockProc);
    ShowWindow(autolock_hwnd, SW_SHOWNORMAL);
    SetForegroundWindow(autolock_hwnd);
    SetWindowPos(autolock_hwnd, HWND_TOP, 0, 0, 0, 0,
                 SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
}

static LRESULT CALLBACK TrayWndProc(HWND hwnd, UINT message,
                                    WPARAM wParam, LPARAM lParam)
{
    static bool menuinprogress;
    static UINT msgTaskbarCreated = 0;

    switch (message) {
      case WM_CREATE:
        msgTaskbarCreated = RegisterWindowMessage(_T("TaskbarCreated"));
        break;
      default:
        if (message==msgTaskbarCreated) {
            /*
             * Explorer has been restarted, so the tray icon will
             * have been lost.
             */
            AddTrayIcon(hwnd);
        }
        break;

      case WM_SYSTRAY:
        if (lParam == WM_RBUTTONUP) {
            POINT cursorpos;
            GetCursorPos(&cursorpos);
            PostMessage(hwnd, WM_SYSTRAY2, cursorpos.x, cursorpos.y);
        } else if (lParam == WM_LBUTTONDBLCLK) {
            /* Run the default menu item. */
            UINT menuitem = GetMenuDefaultItem(systray_menu, false, 0);
            if (menuitem != -1)
                PostMessage(hwnd, WM_COMMAND, menuitem, 0);
        }
        break;
      case WM_SYSTRAY2:
        if (!menuinprogress) {
            menuinprogress = true;
            update_sessions();
            SetForegroundWindow(hwnd);
            TrackPopupMenu(systray_menu,
                           TPM_RIGHTALIGN | TPM_BOTTOMALIGN |
                           TPM_RIGHTBUTTON,
                           wParam, lParam, 0, hwnd, NULL);
            menuinprogress = false;
        }
        break;
      case WM_COMMAND:
      case WM_SYSCOMMAND: {
        unsigned command = wParam & ~0xF; /* low 4 bits reserved to Windows */
        switch (command) {
          case IDM_PUTTY: {
            TCHAR cmdline[10];
            cmdline[0] = '\0';
            if (restrict_putty_acl)
                strcat(cmdline, "&R");

            if ((INT_PTR)ShellExecute(hwnd, NULL, putty_path, cmdline,
                                      _T(""), SW_SHOW) <= 32) {
                MessageBox(NULL, "Unable to execute PuTTY!",
                           "Error", MB_OK | MB_ICONERROR);
            }
            break;
          }
          case IDM_CLOSE:
            if (modal_passphrase_hwnd)
                SendMessage(modal_passphrase_hwnd, WM_CLOSE, 0, 0);
            webauthn_cancel();
            SendMessage(hwnd, WM_CLOSE, 0, 0);
            break;
          case IDM_VIEWKEYS:
            create_keylist_window();
            /*
             * Sometimes the window comes up minimised / hidden for
             * no obvious reason. Prevent this. This also brings it
             * to the front if it's already present (the user
             * selected View Keys because they wanted to _see_ the
             * thing).
             */
            SetForegroundWindow(keylist);
            SetWindowPos(keylist, HWND_TOP, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
            break;
          case IDM_ADDKEY:
          case IDM_ADDKEY_ENCRYPTED:
            if (modal_passphrase_hwnd) {
                MessageBeep(MB_ICONERROR);
                SetForegroundWindow(modal_passphrase_hwnd);
                break;
            }
            if (modal_webauthn_active) {
                MessageBeep(MB_ICONERROR);
                break;
            }
            prompt_add_keyfile(command == IDM_ADDKEY_ENCRYPTED);
            break;
          case IDM_REMOVE_ALL:
            pageant_delete_all();
            keylist_update();
            break;
          case IDM_REENCRYPT_ALL:
            pageant_reencrypt_all();
            keylist_update();
            break;
          case IDM_LOCK_ALL:
            autolock_request("Locked on request");
            break;
          case IDM_AUTOLOCK:
            show_autolock_dialog();
            break;
          case IDM_ABOUT:
            if (!aboutbox) {
                aboutbox = CreateDialog(hinst, MAKEINTRESOURCE(IDD_ABOUT),
                                        NULL, AboutProc);
                ShowWindow(aboutbox, SW_SHOWNORMAL);
                /*
                 * Sometimes the window comes up minimised / hidden
                 * for no obvious reason. Prevent this.
                 */
                SetForegroundWindow(aboutbox);
                SetWindowPos(aboutbox, HWND_TOP, 0, 0, 0, 0,
                             SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
            }
            break;
          case IDM_HELP:
            launch_help(hwnd, WINHELP_CTX_pageant_general);
            break;
          default: {
            if (wParam >= IDM_SESSIONS_BASE && wParam <= IDM_SESSIONS_MAX) {
                MENUITEMINFO mii;
                TCHAR buf[MAX_PATH + 1];
                TCHAR param[MAX_PATH + 1];
                memset(&mii, 0, sizeof(mii));
                mii.cbSize = sizeof(mii);
                mii.fMask = MIIM_TYPE;
                mii.cch = MAX_PATH;
                mii.dwTypeData = buf;
                GetMenuItemInfo(session_menu, wParam, false, &mii);
                param[0] = '\0';
                if (restrict_putty_acl)
                    strcat(param, "&R");
                strcat(param, "@");
                strcat(param, mii.dwTypeData);
                if ((INT_PTR)ShellExecute(hwnd, NULL, putty_path, param,
                                          _T(""), SW_SHOW) <= 32) {
                    MessageBox(NULL, "Unable to execute PuTTY!", "Error",
                               MB_OK | MB_ICONERROR);
                }
            }
            break;
          }
        }
        break;
      }
      case WM_TIMER:
        if (wParam == AUTOLOCK_TIMER_ID) {
            autolock_tick();
            return 0;
        }
        break;
      case WM_WTSSESSION_CHANGE:
        if (wParam == WTS_SESSION_LOCK && alcfg.on_screen_lock)
            autolock_request("Workstation locked");
        else if ((wParam == WTS_CONSOLE_DISCONNECT ||
                  wParam == WTS_REMOTE_DISCONNECT) && alcfg.on_disconnect)
            autolock_request("Session disconnected");
        return 0;
      case WM_POWERBROADCAST:
        if (wParam == PBT_APMSUSPEND && alcfg.on_suspend)
            autolock_request("Computer going to sleep");
        return TRUE;
      case WM_NETEVENT:
      case WM_DONE_WITH_SOCKET:
        winselgui_response(message, wParam, lParam);
        return 0;
      case WM_DESTROY:
        quit_help(hwnd);
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProc(hwnd, message, wParam, lParam);
}

static LRESULT CALLBACK wm_copydata_WndProc(HWND hwnd, UINT message,
                                            WPARAM wParam, LPARAM lParam)
{
    switch (message) {
      case WM_COPYDATA: {
        COPYDATASTRUCT *cds;
        char *mapname, *err;

        cds = (COPYDATASTRUCT *) lParam;
        if (cds->dwData != AGENT_COPYDATA_ID)
            return 0;              /* not our message, mate */
        mapname = (char *) cds->lpData;
        if (mapname[cds->cbData - 1] != '\0')
            return 0;              /* failure to be ASCIZ! */
        err = answer_filemapping_message(mapname);
        if (err) {
#ifdef DEBUG_IPC
            debug("IPC failed: %s\n", err);
#endif
            sfree(err);
            return 0;
        }
        return 1;
      }
    }

    return DefWindowProc(hwnd, message, wParam, lParam);
}

static DWORD WINAPI wm_copydata_threadfunc(void *param)
{
    HINSTANCE inst = *(HINSTANCE *)param;

    HWND ipchwnd = CreateWindow(IPCCLASSNAME, IPCWINTITLE,
                                WS_OVERLAPPEDWINDOW | WS_VSCROLL,
                                CW_USEDEFAULT, CW_USEDEFAULT,
                                100, 100, NULL, NULL, inst, NULL);
    ShowWindow(ipchwnd, SW_HIDE);

    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0) == 1) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return 0;
}

/*
 * Fork and Exec the command in cmdline. [DBW]
 */
void spawn_cmd(const char *cmdline, const char *args, int show)
{
    if (ShellExecute(NULL, _T("open"), cmdline,
                     args, NULL, show) <= (HINSTANCE) 32) {
        char *msg;
        msg = dupprintf("Failed to run \"%s\": %s", cmdline,
                        win_strerror(GetLastError()));
        MessageBox(NULL, msg, APPNAME, MB_OK | MB_ICONEXCLAMATION);
        sfree(msg);
    }
}

void noise_ultralight(NoiseSourceId id, unsigned long data)
{
    /* Pageant doesn't use random numbers, so we ignore this */
}

void cleanup_exit(int code)
{
    shutdown_help();
    exit(code);
}

static bool winpgnt_listener_ask_passphrase(
    PageantListenerClient *plc, PageantClientDialogId *dlgid,
    const char *comment)
{
    return ask_passphrase_common(dlgid, comment);
}

struct winpgnt_client {
    PageantListenerClient plc;
};
static const PageantListenerClientVtable winpgnt_vtable = {
    .log = NULL, /* no logging */
    .ask_passphrase = winpgnt_listener_ask_passphrase,
};

static struct winpgnt_client wpc[1];

HINSTANCE hinst;

static NORETURN void opt_error(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    char *msg = dupvprintf(fmt, ap);
    va_end(ap);

    MessageBox(NULL, msg, "Pageant command line error", MB_ICONERROR | MB_OK);

    exit(1);
}

#ifdef LEGACY_WINDOWS
BOOL sw_PeekMessage(LPMSG msg, HWND hwnd, UINT min, UINT max, UINT remove)
{
    static bool unicode_unavailable = false;
    if (!unicode_unavailable) {
        BOOL ret = PeekMessageW(msg, hwnd, min, max, remove);
        if (!ret && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED)
            unicode_unavailable = true; /* don't try again */
        else
            return ret;
    }
    return PeekMessageA(msg, hwnd, min, max, remove);
}
#else
#define sw_PeekMessage PeekMessageW
#endif

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmdline, int show)
{
    MSG msg;
    const char *command = NULL;
    const char *unixsocket = NULL;
    bool show_keylist_on_startup = false;
    Filename *openssh_config_file = NULL;

    typedef struct CommandLineKey {
        Filename *fn;
        bool add_encrypted;
    } CommandLineKey;

    CommandLineKey *clkeys = NULL;
    size_t nclkeys = 0, clkeysize = 0;

    dll_hijacking_protection();
    enable_dit();

    hinst = inst;
    last_activity_tick = last_key_use_tick = GetTickCount();

    if (should_have_security()) {
        /*
         * Attempt to get the security API we need.
         */
        if (!got_advapi()) {
            MessageBox(NULL,
                       "Unable to access security APIs. Pageant will\n"
                       "not run, in case it causes a security breach.",
                       "Pageant Fatal Error", MB_ICONERROR | MB_OK);
            return 1;
        }
    }

    /*
     * See if we can find our Help file.
     */
    init_help();

    /*
     * Look for the PuTTY binary (we will enable the saved session
     * submenu if we find it).
     */
    {
        char b[2048], *p, *q, *r;
        FILE *fp;
        GetModuleFileName(NULL, b, sizeof(b) - 16);
        r = b;
        p = strrchr(b, '\\');
        if (p && p >= r) r = p+1;
        q = strrchr(b, ':');
        if (q && q >= r) r = q+1;
        strcpy(r, "putty.exe");
        if ( (fp = fopen(b, "r")) != NULL) {
            putty_path = dupstr(b);
            fclose(fp);
        } else
            putty_path = NULL;
    }

    /*
     * Process the command line, handling anything that can be done
     * immediately, but deferring adding keys until after we've
     * started up the main agent. Details of keys to be added are
     * stored in the 'clkeys' array.
     */
    bool add_keys_encrypted = false;

    /*
     * Automatic locking settings: start from those saved in the
     * registry, then let command-line options override them.
     */
    autolock_load_settings();
    AutoLockConfig cl_alcfg;
    memset(&cl_alcfg, 0, sizeof(cl_alcfg));
    bool cl_idle = false, cl_agent_idle = false, cl_times = false;
    bool cl_screen_lock = false, cl_disconnect = false, cl_suspend = false;
    bool cl_keep = false;
    bool create_passkey = false;

    AuxMatchOpt amo = aux_match_opt_init(opt_error);
    while (!aux_match_done(&amo)) {
        CmdlineArg *valarg;
        #define match_opt(...) aux_match_opt( \
            &amo, NULL, __VA_ARGS__, (const char *)NULL)
        #define match_optval(...) aux_match_opt( \
            &amo, &valarg, __VA_ARGS__, (const char *)NULL)

        if (aux_match_arg(&amo, &valarg)) {
            /*
             * Non-option arguments are expected to be key files, and
             * added to clkeys.
             */
            sgrowarray(clkeys, clkeysize, nclkeys);
            CommandLineKey *clkey = &clkeys[nclkeys++];
            clkey->fn = cmdline_arg_to_filename(valarg);
            clkey->add_encrypted = add_keys_encrypted;
        } else if (match_opt("-pgpfp")) {
            pgp_fingerprints_msgbox(NULL);
            return 0;
        } else if (match_opt("-restrict-acl", "-restrict_acl",
                             "-restrictacl")) {
            restrict_process_acl();
        } else if (match_opt("-restrict-putty-acl", "-restrict_putty_acl")) {
            restrict_putty_acl = true;
        } else if (match_opt("-no-decrypt", "-no_decrypt",
                             "-nodecrypt", "-encrypted")) {
            add_keys_encrypted = true;
        } else if (match_opt("-keylist")) {
            show_keylist_on_startup = true;
        } else if (match_optval("-lock-idle", "-lock_idle")) {
            /* lock keys after this much keyboard/mouse inactivity
             * (0 disables) */
            const char *val = cmdline_arg_to_str(valarg);
            if (!parse_duration(val, &cl_alcfg.idle_secs))
                opt_error("bad duration '%s' for -lock-idle (expected "
                          "e.g. '60' or '60m' for minutes, '90s', '1h')\n",
                          val);
            cl_idle = true;
        } else if (match_optval("-lock-agent-idle", "-lock_agent_idle")) {
            /* lock keys after this long without any key being used */
            const char *val = cmdline_arg_to_str(valarg);
            if (!parse_duration(val, &cl_alcfg.agent_idle_secs))
                opt_error("bad duration '%s' for -lock-agent-idle "
                          "(expected e.g. '30', '30m', '90s', '1h')\n", val);
            cl_agent_idle = true;
        } else if (match_optval("-lock-at", "-lock_at")) {
            /* lock keys every day at this time (repeatable) */
            const char *val = cmdline_arg_to_str(valarg);
            int t[AUTOLOCK_MAX_TIMES];
            size_t n;
            if (!parse_times(val, t, &n) || n == 0)
                opt_error("bad time '%s' for -lock-at (expected HH:MM)\n",
                          val);
            for (size_t k = 0; k < n; k++) {
                if (cl_alcfg.ntimes >= AUTOLOCK_MAX_TIMES)
                    opt_error("too many -lock-at times\n");
                cl_alcfg.times[cl_alcfg.ntimes++] = t[k];
            }
            cl_times = true;
        } else if (match_opt("-lock-on-screenlock", "-lock_on_screenlock")) {
            cl_alcfg.on_screen_lock = cl_screen_lock = true;
        } else if (match_opt("-lock-on-disconnect", "-lock_on_disconnect")) {
            cl_alcfg.on_disconnect = cl_disconnect = true;
        } else if (match_opt("-lock-on-sleep", "-lock_on_sleep")) {
            cl_alcfg.on_suspend = cl_suspend = true;
        } else if (match_opt("-lock-keep-unencryptable",
                             "-lock_keep_unencryptable")) {
            cl_keep = true;
        } else if (match_opt("-webauthn-create-passkey",
                             "-webauthn_create_passkey")) {
            create_passkey = true;
        } else if (match_optval("-openssh-config", "-openssh_config")) {
            openssh_config_file = cmdline_arg_to_filename(valarg);
        } else if (match_optval("-unix")) {
            /* UNICODE: should this be a Unicode filename? Is there a
             * Unicode version of connect() that lets you give a
             * Unicode pathname when making an AF_UNIX socket? */
            unixsocket = cmdline_arg_to_str(valarg);
        } else if (match_opt("-c")) {
            /*
             * If we see `-c', then the rest of the command line
             * should be treated as a command to be spawned.
             */
            if (amo.arglist->args[amo.index]) {
                /* UNICODE: should use the UTF-8 or wide version, and
                 * CreateProcessW, to pass through arbitrary command lines */
                command = cmdline_arg_remainder_acp(
                    amo.arglist->args[amo.index]);
            } else {
                command = "";
            }
            break;
        } else {
            opt_error("unrecognised option '%s'\n",
                      cmdline_arg_to_str(amo.arglist->args[amo.index]));
        }
    }

    if (cl_idle)
        alcfg.idle_secs = cl_alcfg.idle_secs;
    if (cl_agent_idle)
        alcfg.agent_idle_secs = cl_alcfg.agent_idle_secs;
    if (cl_times) {
        memcpy(alcfg.times, cl_alcfg.times, sizeof(alcfg.times));
        alcfg.ntimes = cl_alcfg.ntimes;
    }
    if (cl_screen_lock)
        alcfg.on_screen_lock = true;
    if (cl_disconnect)
        alcfg.on_disconnect = true;
    if (cl_suspend)
        alcfg.on_suspend = true;
    if (cl_keep)
        alcfg.remove_unencryptable = false;

    /* A one-off job, which doesn't involve being (or finding) the agent */
    if (create_passkey)
        return create_local_passkey_ui();

    /*
     * Create and lock an interprocess mutex while we figure out
     * whether we're going to be the Pageant server or a client. That
     * way, two Pageant processes started up simultaneously will be
     * able to agree on which one becomes the server without a race
     * condition.
     */
    HANDLE mutex;
    {
        char *err;
        char *mutexname = agent_mutex_name();
        mutex = lock_interprocess_mutex(mutexname, &err);
        sfree(mutexname);
        if (!mutex) {
            MessageBox(NULL, err, "Pageant Error", MB_ICONERROR | MB_OK);
            return 1;
        }
    }

    /*
     * Find out if Pageant is already running.
     */
    already_running = agent_exists();

    /*
     * If it isn't, we're going to be the primary Pageant that stays
     * running, so set up all the machinery to answer requests.
     */
    if (!already_running) {
        /*
         * Set up the window class for the hidden window that receives
         * all the messages to do with our presence in the system tray.
         */

        if (!prev) {
            WNDCLASS wndclass;

            memset(&wndclass, 0, sizeof(wndclass));
            wndclass.lpfnWndProc = TrayWndProc;
            wndclass.hInstance = inst;
            wndclass.hIcon = LoadIcon(inst, MAKEINTRESOURCE(IDI_MAINICON));
            wndclass.lpszClassName = TRAYCLASSNAME;

            RegisterClass(&wndclass);
        }

        keylist = NULL;

        traywindow = CreateWindow(TRAYCLASSNAME, TRAYWINTITLE,
                                  WS_OVERLAPPEDWINDOW | WS_VSCROLL,
                                  CW_USEDEFAULT, CW_USEDEFAULT,
                                  100, 100, NULL, NULL, inst, NULL);
        winselgui_set_hwnd(traywindow);

        /*
         * Initialise the cross-platform Pageant code.
         */
        pageant_init();

        /*
         * Set up a named-pipe listener.
         */
        wpc->plc.vt = &winpgnt_vtable;
        wpc->plc.suppress_logging = true;
        if (should_have_security()) {
            Plug *pl_plug;
            struct pageant_listen_state *pl =
                pageant_listener_new(&pl_plug, &wpc->plc);
            char *pipename = agent_named_pipe_name();
            Socket *sock = new_named_pipe_listener(pipename, pl_plug);
            if (sk_socket_error(sock)) {
                char *err = dupprintf("Unable to open named pipe at %s "
                                      "for SSH agent:\n%s", pipename,
                                      sk_socket_error(sock));
                MessageBox(NULL, err, "Pageant Error", MB_ICONERROR | MB_OK);
                return 1;
            }
            pageant_listener_got_socket(pl, sock);

            /*
             * If we've been asked to write out an OpenSSH config file
             * pointing at the named pipe, do so.
             */
            if (openssh_config_file) {
                FILE *fp = f_open(openssh_config_file, "w", true);
                if (!fp) {
                    char *err = dupprintf(
                        "Unable to write OpenSSH config file to %s",
                        filename_to_str(openssh_config_file));
                    MessageBox(NULL, err, "Pageant Error",
                               MB_ICONERROR | MB_OK);
                    return 1;
                }
                fputs("IdentityAgent \"", fp);
                /* Some versions of Windows OpenSSH prefer / to \ as the path
                 * separator; others don't mind, but as far as we know, no
                 * version _objects_ to /, so we use it unconditionally. */
                for (const char *p = pipename; *p; p++) {
                    char c = *p;
                    if (c == '\\')
                        c = '/';
                    fputc(c, fp);
                }
                fputs("\"\n", fp);
                fclose(fp);
            }

            sfree(pipename);
        }

        /*
         * Set up an AF_UNIX listener too, if we were asked to.
         */
        if (unixsocket) {
            sk_init();

            /* FIXME: diagnose any error except file-not-found. Also,
             * check the file type if possible? */
            remove(unixsocket);

            Plug *pl_plug;
            struct pageant_listen_state *pl =
                pageant_listener_new(&pl_plug, &wpc->plc);
            Socket *sock = sk_newlistener_unix(unixsocket, pl_plug);
            if (sk_socket_error(sock)) {
                char *err = dupprintf("Unable to open AF_UNIX socket at %s "
                                      "for SSH agent:\n%s", unixsocket,
                                      sk_socket_error(sock));
                MessageBox(NULL, err, "Pageant Error", MB_ICONERROR | MB_OK);
                return 1;
            }
            pageant_listener_got_socket(pl, sock);
        }

        /*
         * Set up the window class for the hidden window that receives
         * the WM_COPYDATA message used by the old-style Pageant IPC
         * system.
         */
        if (!prev) {
            WNDCLASS wndclass;

            memset(&wndclass, 0, sizeof(wndclass));
            wndclass.lpfnWndProc = wm_copydata_WndProc;
            wndclass.hInstance = inst;
            wndclass.lpszClassName = IPCCLASSNAME;

            RegisterClass(&wndclass);
        }

        /*
         * And launch the subthread which will open that hidden window and
         * handle WM_COPYDATA messages on it.
         */
        wmcpc.vt = &wmcpc_vtable;
        wmcpc.suppress_logging = true;
        pageant_register_client(&wmcpc);
        DWORD wm_copydata_threadid;
        wmct.ev_msg_ready = CreateEvent(NULL, false, false, NULL);
        wmct.ev_reply_ready = CreateEvent(NULL, false, false, NULL);
        HANDLE hThread = CreateThread(NULL, 0, wm_copydata_threadfunc,
                                      &inst, 0, &wm_copydata_threadid);
        if (hThread)
            CloseHandle(hThread); /* we don't need the thread handle */
        add_handle_wait(wmct.ev_msg_ready, wm_copydata_got_msg, NULL);
    }

    /*
     * Now we're either a fully set up Pageant server, or we know one
     * is running somewhere else. Either way, now it's safe to unlock
     * the mutex.
     */
    unlock_interprocess_mutex(mutex);

    /*
     * Add any keys provided on the command line.
     */
    for (size_t i = 0; i < nclkeys; i++) {
        CommandLineKey *clkey = &clkeys[i];
        win_add_keyfile(clkey->fn, clkey->add_encrypted);
        filename_free(clkey->fn);
    }
    sfree(clkeys);
    /* And forget any passphrases we stashed during that loop. */
    pageant_forget_passphrases();

    /*
     * Now our keys are present, spawn a command, if we were asked to.
     */
    if (command) {
        char *args;
        if (command[0] == '"')
            args = strchr(++command, '"');
        else
            args = strchr(command, ' ');
        if (args) {
            *args++ = 0;
            while (*args && isspace((unsigned char)*args)) args++;
        }
        spawn_cmd(command, args, show);
    }

    /*
     * If Pageant was already running, we leave now. If we haven't
     * even taken any auxiliary action (spawned a command or added
     * keys), complain.
     */
    if (already_running) {
        if (!command && !nclkeys) {
            MessageBox(NULL, "Pageant is already running", "Pageant Error",
                       MB_ICONERROR | MB_OK);
        }
        return 0;
    }

    /* Set up a system tray icon */
    AddTrayIcon(traywindow);

    /* Accelerators used: nsvkxalt */
    systray_menu = CreatePopupMenu();
    if (putty_path) {
        session_menu = CreateMenu();
        AppendMenu(systray_menu, MF_ENABLED, IDM_PUTTY, "&New Session");
        AppendMenu(systray_menu, MF_POPUP | MF_ENABLED,
                   (UINT_PTR) session_menu, "&Saved Sessions");
        AppendMenu(systray_menu, MF_SEPARATOR, 0, 0);
    }
    AppendMenu(systray_menu, MF_ENABLED, IDM_VIEWKEYS,
               "&View Keys");
    AppendMenu(systray_menu, MF_ENABLED, IDM_ADDKEY, "Add &Key");
    AppendMenu(systray_menu, MF_ENABLED, IDM_ADDKEY_ENCRYPTED,
               "Add key (encrypted)");
    AppendMenu(systray_menu, MF_SEPARATOR, 0, 0);
    AppendMenu(systray_menu, MF_ENABLED, IDM_REMOVE_ALL,
               "Remove All Keys");
    AppendMenu(systray_menu, MF_ENABLED, IDM_REENCRYPT_ALL,
               "Re-encrypt All Keys");
    AppendMenu(systray_menu, MF_ENABLED, IDM_LOCK_ALL,
               "&Lock All Keys Now");
    AppendMenu(systray_menu, MF_SEPARATOR, 0, 0);
    AppendMenu(systray_menu, MF_ENABLED, IDM_AUTOLOCK,
               "Au&tomatic Locking...");
    if (has_help())
        AppendMenu(systray_menu, MF_ENABLED, IDM_HELP, "&Help");
    AppendMenu(systray_menu, MF_ENABLED, IDM_ABOUT, "&About");
    AppendMenu(systray_menu, MF_SEPARATOR, 0, 0);
    AppendMenu(systray_menu, MF_ENABLED, IDM_CLOSE, "E&xit");
    initial_menuitems_count = GetMenuItemCount(session_menu);

    /* Set the default menu item. */
    SetMenuDefaultItem(systray_menu, IDM_VIEWKEYS, false);

    ShowWindow(traywindow, SW_HIDE);

    /* Open the visible key list window, if we've been asked to. */
    if (show_keylist_on_startup)
        create_keylist_window();

    /*
     * Set up automatic locking. The timer runs regardless, so that
     * settings changed in the dialog take effect at once; so do the
     * session notifications.
     */
    pageant_key_used_hook = key_used;
    autolock_last_check = local_minutes_now();
    SetTimer(traywindow, AUTOLOCK_TIMER_ID, AUTOLOCK_TIMER_PERIOD, NULL);
    {
        HMODULE wtsapi = load_system32_dll("wtsapi32.dll");
        GET_WINDOWS_FUNCTION_NO_TYPECHECK(wtsapi,
                                          WTSRegisterSessionNotification);
        if (p_WTSRegisterSessionNotification)
            p_WTSRegisterSessionNotification(traywindow,
                                             NOTIFY_FOR_THIS_SESSION);
    }

    /*
     * Main message loop.
     */
    while (true) {
        int n;

        HandleWaitList *hwl = get_handle_wait_list();

        DWORD timeout = toplevel_callback_pending() ? 0 : INFINITE;
        n = MsgWaitForMultipleObjects(hwl->nhandles, hwl->handles, false,
                                      timeout, QS_ALLINPUT);

        if ((unsigned)(n - WAIT_OBJECT_0) < (unsigned)hwl->nhandles)
            handle_wait_activate(hwl, n - WAIT_OBJECT_0);
        handle_wait_list_free(hwl);

        while (sw_PeekMessage(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT)
                goto finished;         /* two-level break */

            if (IsWindow(keylist) && IsDialogMessage(keylist, &msg))
                continue;
            if (IsWindow(aboutbox) && IsDialogMessage(aboutbox, &msg))
                continue;
            if (IsWindow(nonmodal_passphrase_hwnd) &&
                IsDialogMessage(nonmodal_passphrase_hwnd, &msg))
                continue;
            if (IsWindow(ondemand_webauthn_hwnd) &&
                IsDialogMessage(ondemand_webauthn_hwnd, &msg))
                continue;
            if (IsWindow(autolock_hwnd) &&
                IsDialogMessage(autolock_hwnd, &msg))
                continue;

            TranslateMessage(&msg);
            DispatchMessage(&msg);
        }

        run_toplevel_callbacks();
    }
  finished:

    /* Clean up the system tray icon */
    {
        NOTIFYICONDATA tnid;

        tnid.cbSize = sizeof(NOTIFYICONDATA);
        tnid.hWnd = traywindow;
        tnid.uID = 1;

        Shell_NotifyIcon(NIM_DELETE, &tnid);

        DestroyMenu(systray_menu);
    }

    if (keypath)
        filereq_saved_dir_free(keypath);

    if (openssh_config_file) {
        /*
         * Leave this file around, but empty it, so that it doesn't
         * refer to a pipe we aren't listening on any more.
         */
        FILE *fp = f_open(openssh_config_file, "w", true);
        if (fp)
            fclose(fp);
    }

    cleanup_exit(msg.wParam);
    return msg.wParam;                 /* just in case optimiser complains */
}
