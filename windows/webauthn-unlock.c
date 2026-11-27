/*
 * webauthn-unlock.c: unlock Pageant key passphrases using a WebAuthn
 * / FIDO2 authenticator, via the hmac-secret (a.k.a. PRF) extension
 * of the Windows WebAuthn API (webauthn.dll).
 *
 * Enrolment: we create a discoverable WebAuthn credential (a passkey)
 * with hmac-secret / PRF enabled - or pick up one made elsewhere,
 * such as locally on the Remote Desktop client computer - and
 * then perform an assertion with that credential
 * and a random salt, which makes the authenticator compute a 32-byte
 * secret that only it can reproduce. From that secret we derive an
 * encryption key and a MAC key, and use them to encrypt the key's
 * passphrase. The credential ID, the salt and the encrypted
 * passphrase are stored in the registry, keyed by a hash of the
 * public key.
 *
 * A key may have several authenticators enrolled (say, two security
 * keys and a phone): each gets its own credential and its own
 * encrypted copy of the passphrase, under a salt shared by them all.
 *
 * Unlocking: perform another assertion, offering all the stored
 * credential IDs so that the user can use any of their
 * authenticators, recompute the secret, verify the MAC and decrypt
 * the passphrase from the entry for the credential that was used.
 *
 * Calls into webauthn.dll block until the user has finished
 * interacting with the Windows security dialog, so we always make
 * them in a subthread. The subthread touches nothing but its own
 * WebAuthnOp; all the crypto, the registry access and the PuTTY
 * memory allocation happen in the main thread.
 */

#include <wchar.h>

#include "putty.h"
#include "ssh.h"
#include "misc.h"
#include "webauthn-unlock.h"

#include <commctrl.h>

/* ----------------------------------------------------------------------
 * Our own declarations of the parts of the WebAuthn API that we use.
 *
 * These are transcribed from Microsoft's <webauthn.h> (as published
 * at https://github.com/microsoft/webauthn). We don't include that
 * header, because the versions of it shipped with many toolchains
 * are too old to contain the hmac-secret fields we need. Each
 * structure is versioned by its first field, so it is safe for us
 * to declare only a prefix of it, as long as the dwVersion we pass
 * in doesn't claim more fields than we declare, and as long as we
 * check dwVersion before reading fields of output structures.
 */

#define WA_API_VERSION_4 4             /* adds hmac-secret on assertion */
#define WA_API_VERSION_6 6             /* adds bEnablePrf */
#define WA_API_VERSION_8 8             /* adds PRF on creation */

#define WA_RP_ENTITY_INFORMATION_VERSION_1 1
#define WA_USER_ENTITY_INFORMATION_VERSION_1 1
#define WA_CLIENT_DATA_VERSION_1 1
#define WA_COSE_CREDENTIAL_PARAMETER_VERSION_1 1
#define WA_CREDENTIAL_VERSION_1 1
#define WA_CREDENTIAL_EX_VERSION_1 1
#define WA_CREDENTIAL_ATTESTATION_VERSION_3 3
#define WA_MAKE_CREDENTIAL_OPTIONS_VERSION_5 5
#define WA_MAKE_CREDENTIAL_OPTIONS_VERSION_6 6
#define WA_MAKE_CREDENTIAL_OPTIONS_VERSION_8 8
#define WA_GET_ASSERTION_OPTIONS_VERSION_6 6
#define WA_GET_ASSERTION_OPTIONS_VERSION_8 8
/* dwFlags: the salts are raw hmac-secret salts, not PRF inputs */
#define WA_HMAC_SECRET_VALUES_FLAG 0x00100000
#define WA_ASSERTION_VERSION_3 3

#define WA_CREDENTIAL_TYPE_PUBLIC_KEY L"public-key"
#define WA_HASH_ALGORITHM_SHA_256 L"SHA-256"
#define WA_EXTENSIONS_IDENTIFIER_HMAC_SECRET L"hmac-secret"

#define WA_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256 (-7)
#define WA_COSE_ALGORITHM_EDDSA (-8)
#define WA_COSE_ALGORITHM_RSASSA_PKCS1_V1_5_WITH_SHA256 (-257)

#define WA_AUTHENTICATOR_ATTACHMENT_ANY 0
#define WA_AUTHENTICATOR_ATTACHMENT_PLATFORM 1
#define WA_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM 2
#define WA_USER_VERIFICATION_REQUIREMENT_REQUIRED 1
#define WA_USER_VERIFICATION_REQUIREMENT_DISCOURAGED 3
#define WA_ATTESTATION_CONVEYANCE_PREFERENCE_NONE 1

#define WA_HMAC_SECRET_LENGTH 32

#define WA_CTAP_TRANSPORT_USB 0x00000001
#define WA_CTAP_TRANSPORT_NFC 0x00000002
#define WA_CTAP_TRANSPORT_BLE 0x00000004
#define WA_CTAP_TRANSPORT_INTERNAL 0x00000010
#define WA_CTAP_TRANSPORT_HYBRID 0x00000020
#define WA_CTAP_TRANSPORT_SMART_CARD 0x00000040

typedef struct WA_RP_ENTITY_INFORMATION {
    DWORD dwVersion;
    PCWSTR pwszId;
    PCWSTR pwszName;
    PCWSTR pwszIcon;
} WA_RP_ENTITY_INFORMATION;

typedef struct WA_USER_ENTITY_INFORMATION {
    DWORD dwVersion;
    DWORD cbId;
    PBYTE pbId;
    PCWSTR pwszName;
    PCWSTR pwszIcon;
    PCWSTR pwszDisplayName;
} WA_USER_ENTITY_INFORMATION;

typedef struct WA_CLIENT_DATA {
    DWORD dwVersion;
    DWORD cbClientDataJSON;
    PBYTE pbClientDataJSON;
    LPCWSTR pwszHashAlgId;
} WA_CLIENT_DATA;

typedef struct WA_COSE_CREDENTIAL_PARAMETER {
    DWORD dwVersion;
    LPCWSTR pwszCredentialType;
    LONG lAlg;
} WA_COSE_CREDENTIAL_PARAMETER;

typedef struct WA_COSE_CREDENTIAL_PARAMETERS {
    DWORD cCredentialParameters;
    WA_COSE_CREDENTIAL_PARAMETER *pCredentialParameters;
} WA_COSE_CREDENTIAL_PARAMETERS;

typedef struct WA_CREDENTIAL {
    DWORD dwVersion;
    DWORD cbId;
    PBYTE pbId;
    LPCWSTR pwszCredentialType;
} WA_CREDENTIAL;

typedef struct WA_CREDENTIALS {
    DWORD cCredentials;
    WA_CREDENTIAL *pCredentials;
} WA_CREDENTIALS;

typedef struct WA_CREDENTIAL_EX {
    DWORD dwVersion;
    DWORD cbId;
    PBYTE pbId;
    LPCWSTR pwszCredentialType;
    DWORD dwTransports;
} WA_CREDENTIAL_EX;

typedef struct WA_CREDENTIAL_LIST {
    DWORD cCredentials;
    WA_CREDENTIAL_EX **ppCredentials;
} WA_CREDENTIAL_LIST;

typedef struct WA_EXTENSION {
    LPCWSTR pwszExtensionIdentifier;
    DWORD cbExtension;
    PVOID pvExtension;
} WA_EXTENSION;

typedef struct WA_EXTENSIONS {
    DWORD cExtensions;
    WA_EXTENSION *pExtensions;
} WA_EXTENSIONS;

typedef struct WA_HMAC_SECRET_SALT {
    DWORD cbFirst;
    PBYTE pbFirst;
    DWORD cbSecond;
    PBYTE pbSecond;
} WA_HMAC_SECRET_SALT;

typedef struct WA_CRED_WITH_HMAC_SECRET_SALT {
    DWORD cbCredID;
    PBYTE pbCredID;
    WA_HMAC_SECRET_SALT *pHmacSecretSalt;
} WA_CRED_WITH_HMAC_SECRET_SALT;

typedef struct WA_HMAC_SECRET_SALT_VALUES {
    WA_HMAC_SECRET_SALT *pGlobalHmacSalt;
    DWORD cCredWithHmacSecretSaltList;
    WA_CRED_WITH_HMAC_SECRET_SALT *pCredWithHmacSecretSaltList;
} WA_HMAC_SECRET_SALT_VALUES;

/* Fields up to WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_8 */
typedef struct WA_MAKE_CREDENTIAL_OPTIONS {
    DWORD dwVersion;
    DWORD dwTimeoutMilliseconds;
    WA_CREDENTIALS CredentialList;
    WA_EXTENSIONS Extensions;
    DWORD dwAuthenticatorAttachment;
    BOOL bRequireResidentKey;
    DWORD dwUserVerificationRequirement;
    DWORD dwAttestationConveyancePreference;
    DWORD dwFlags;
    /* VERSION_2 */
    GUID *pCancellationId;
    /* VERSION_3 */
    WA_CREDENTIAL_LIST *pExcludeCredentialList;
    /* VERSION_4 */
    DWORD dwEnterpriseAttestation;
    DWORD dwLargeBlobSupport;
    BOOL bPreferResidentKey;
    /* VERSION_5 */
    BOOL bBrowserInPrivateMode;
    /* VERSION_6 */
    BOOL bEnablePrf;
    /* VERSION_7 */
    void *pLinkedDevice;
    DWORD cbJsonExt;
    PBYTE pbJsonExt;
    /* VERSION_8 */
    WA_HMAC_SECRET_SALT *pPRFGlobalEval;
    DWORD cCredentialHints;
    LPCWSTR *ppwszCredentialHints;
    BOOL bThirdPartyPayment;
} WA_MAKE_CREDENTIAL_OPTIONS;

/* Fields up to WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_8 */
typedef struct WA_GET_ASSERTION_OPTIONS {
    DWORD dwVersion;
    DWORD dwTimeoutMilliseconds;
    WA_CREDENTIALS CredentialList;
    WA_EXTENSIONS Extensions;
    DWORD dwAuthenticatorAttachment;
    DWORD dwUserVerificationRequirement;
    DWORD dwFlags;
    /* VERSION_2 */
    PCWSTR pwszU2fAppId;
    BOOL *pbU2fAppId;
    /* VERSION_3 */
    GUID *pCancellationId;
    /* VERSION_4 */
    WA_CREDENTIAL_LIST *pAllowCredentialList;
    /* VERSION_5 */
    DWORD dwCredLargeBlobOperation;
    DWORD cbCredLargeBlob;
    PBYTE pbCredLargeBlob;
    /* VERSION_6 */
    WA_HMAC_SECRET_SALT_VALUES *pHmacSecretSaltValues;
    BOOL bBrowserInPrivateMode;
    /* VERSION_7 */
    void *pLinkedDevice;
    BOOL bAutoFill;
    DWORD cbJsonExt;
    PBYTE pbJsonExt;
    /* VERSION_8 */
    DWORD cCredentialHints;
    LPCWSTR *ppwszCredentialHints;
} WA_GET_ASSERTION_OPTIONS;

/* Output structure: fields up to WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_7 */
typedef struct WA_CREDENTIAL_ATTESTATION {
    DWORD dwVersion;
    PCWSTR pwszFormatType;
    DWORD cbAuthenticatorData;
    PBYTE pbAuthenticatorData;
    DWORD cbAttestation;
    PBYTE pbAttestation;
    DWORD dwAttestationDecodeType;
    PVOID pvAttestationDecode;
    DWORD cbAttestationObject;
    PBYTE pbAttestationObject;
    DWORD cbCredentialId;
    PBYTE pbCredentialId;
    /* VERSION_2 */
    WA_EXTENSIONS Extensions;
    /* VERSION_3 */
    DWORD dwUsedTransport;
    /* VERSION_4 */
    BOOL bEpAtt;
    BOOL bLargeBlobSupported;
    BOOL bResidentKey;
    /* VERSION_5 */
    BOOL bPrfEnabled;
    /* VERSION_6 */
    DWORD cbUnsignedExtensionOutputs;
    PBYTE pbUnsignedExtensionOutputs;
    /* VERSION_7 */
    WA_HMAC_SECRET_SALT *pHmacSecret;
    BOOL bThirdPartyPayment;
} WA_CREDENTIAL_ATTESTATION;

/* Output structure: fields up to WEBAUTHN_ASSERTION_VERSION_3 */
typedef struct WA_ASSERTION {
    DWORD dwVersion;
    DWORD cbAuthenticatorData;
    PBYTE pbAuthenticatorData;
    DWORD cbSignature;
    PBYTE pbSignature;
    WA_CREDENTIAL Credential;
    DWORD cbUserId;
    PBYTE pbUserId;
    /* VERSION_2 */
    WA_EXTENSIONS Extensions;
    DWORD cbCredLargeBlob;
    PBYTE pbCredLargeBlob;
    DWORD dwCredLargeBlobStatus;
    /* VERSION_3 */
    WA_HMAC_SECRET_SALT *pHmacSecret;
    /* VERSION_4 */
    DWORD dwUsedTransport;
} WA_ASSERTION;

DECL_WINDOWS_FUNCTION(static, DWORD, WebAuthNGetApiVersionNumber, (void));
DECL_WINDOWS_FUNCTION(static, HRESULT, WebAuthNAuthenticatorMakeCredential,
                      (HWND, const WA_RP_ENTITY_INFORMATION *,
                       const WA_USER_ENTITY_INFORMATION *,
                       const WA_COSE_CREDENTIAL_PARAMETERS *,
                       const WA_CLIENT_DATA *,
                       const WA_MAKE_CREDENTIAL_OPTIONS *,
                       WA_CREDENTIAL_ATTESTATION **));
DECL_WINDOWS_FUNCTION(static, HRESULT, WebAuthNAuthenticatorGetAssertion,
                      (HWND, LPCWSTR, const WA_CLIENT_DATA *,
                       const WA_GET_ASSERTION_OPTIONS *, WA_ASSERTION **));
DECL_WINDOWS_FUNCTION(static, void, WebAuthNFreeCredentialAttestation,
                      (WA_CREDENTIAL_ATTESTATION *));
DECL_WINDOWS_FUNCTION(static, void, WebAuthNFreeAssertion,
                      (WA_ASSERTION *));
DECL_WINDOWS_FUNCTION(static, HRESULT, WebAuthNGetCancellationId, (GUID *));
DECL_WINDOWS_FUNCTION(static, HRESULT, WebAuthNCancelCurrentOperation,
                      (const GUID *));
DECL_WINDOWS_FUNCTION(static, PCWSTR, WebAuthNGetErrorName, (HRESULT));
DECL_WINDOWS_FUNCTION(
    static, HRESULT, WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable,
    (BOOL *));
DECL_WINDOWS_FUNCTION(static, LONG, BCryptGenRandom,
                      (void *, PUCHAR, ULONG, ULONG));
#define WA_BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002

#ifndef NTE_USER_CANCELLED
#define NTE_USER_CANCELLED ((HRESULT)0x80090036L)
#endif

static bool wa_initialised = false;
static bool wa_usable = false;
static DWORD wa_api_version = 0;

/* ----------------------------------------------------------------------
 * Diagnostic log. Windows reports WebAuthn failures with very little
 * detail (most of them just look like the user cancelling), so we
 * keep a log of what we asked for and what came back. It never
 * contains anything secret: no passphrases, salts, PRF outputs or
 * keys - only versions, flags, error codes, timings, the first bytes
 * of credential IDs and the authenticators' labels.
 */
#define WA_LOG_MAX (1024 * 1024)
static CRITICAL_SECTION wa_log_cs;
static bool wa_log_ready = false;
static char *wa_log_file = NULL;

const char *webauthn_log_path(void)
{
    if (!wa_log_file) {
        /* Next to pageant.exe, if we can write there */
        char exe[MAX_PATH];
        DWORD m = GetModuleFileNameA(NULL, exe, sizeof(exe));
        char *slash = (m && m < sizeof(exe)) ? strrchr(exe, '\\') : NULL;
        if (slash) {
            slash[1] = '\0';
            char *candidate = dupprintf("%spageant-webauthn.log", exe);
            FILE *fp = fopen(candidate, "a");
            if (fp) {
                fclose(fp);
                wa_log_file = candidate;
                return wa_log_file;
            }
            sfree(candidate);
        }

        /* Otherwise in the user's local application data folder */
        char dir[MAX_PATH];
        DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", dir, sizeof(dir));
        if (!n || n >= sizeof(dir)) {
            n = GetTempPathA(sizeof(dir), dir);
            if (!n || n >= sizeof(dir))
                return NULL;
        }
        size_t len = strlen(dir);
        wa_log_file = dupprintf("%s%spageant-webauthn.log", dir,
                                (len && dir[len-1] == '\\') ? "" : "\\");
    }
    return wa_log_file;
}

static void wa_log_init(void)
{
    if (wa_log_ready)
        return;
    InitializeCriticalSection(&wa_log_cs);
    const char *path = webauthn_log_path();
    if (path) {
        /* Keep the log from growing without limit */
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (GetFileAttributesExA(path, GetFileExInfoStandard, &fad) &&
            (fad.nFileSizeHigh || fad.nFileSizeLow > WA_LOG_MAX)) {
            char *old = dupprintf("%s.old", path);
            MoveFileExA(path, old, MOVEFILE_REPLACE_EXISTING);
            sfree(old);
        }
    }
    wa_log_ready = true;
}

#define wa_log webauthn_log
void webauthn_log(const char *fmt, ...)
{
    if (!wa_log_ready || !wa_log_file)
        return;
    va_list ap;
    va_start(ap, fmt);
    char *msg = dupvprintf(fmt, ap);
    va_end(ap);
    SYSTEMTIME st;
    GetLocalTime(&st);
    EnterCriticalSection(&wa_log_cs);
    FILE *fp = fopen(wa_log_file, "a");
    if (fp) {
        fprintf(fp, "%04d-%02d-%02d %02d:%02d:%02d.%03d %s\n",
                st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
                st.wSecond, st.wMilliseconds, msg);
        fclose(fp);
    }
    LeaveCriticalSection(&wa_log_cs);
    sfree(msg);
}

/*
 * After a failure, copy Windows' own recent WebAuthn events into our
 * log: they often say much more than the error code we get back. (In
 * a Remote Desktop session with WebAuthn redirection, the interesting
 * events may instead be on the client computer.)
 */
static void wa_log_windows_events(void)
{
    if (!wa_log_ready || !wa_log_file)
        return;
    char sysdir[MAX_PATH];
    UINT n = GetSystemDirectoryA(sysdir, sizeof(sysdir));
    if (!n || n >= sizeof(sysdir))
        return;
    char *exe = dupprintf("%s\\wevtutil.exe", sysdir);
    char *cmd = dupprintf(
        "\"%s\" qe Microsoft-Windows-WebAuthN/Operational /rd:true /c:30 "
        "/f:RenderedXml "
        "/q:\"*[System[TimeCreated[timediff(@SystemTime) <= 180000]]]\"",
        exe);
    wa_log("Windows WebAuthN/Operational events of the last 3 minutes, "
           "newest first:");

    DWORD err = 0, code = (DWORD)-1;
    EnterCriticalSection(&wa_log_cs);
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    HANDLE h = CreateFileA(wa_log_file, FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();
    } else {
        STARTUPINFOA si;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = NULL;
        si.hStdOutput = si.hStdError = h;
        PROCESS_INFORMATION pi;
        if (CreateProcessA(exe, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW,
                           NULL, NULL, &si, &pi)) {
            if (WaitForSingleObject(pi.hProcess, 5000) != WAIT_OBJECT_0)
                TerminateProcess(pi.hProcess, 1);
            GetExitCodeProcess(pi.hProcess, &code);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        } else {
            err = GetLastError();
        }
        CloseHandle(h);
    }
    LeaveCriticalSection(&wa_log_cs);

    if (err)
        wa_log("(could not run wevtutil: %s)", win_strerror(err));
    else
        wa_log("(end of Windows events; wevtutil exit code %lu)",
               (unsigned long)code);
    sfree(cmd);
    sfree(exe);
}

/* Short, non-secret identification of a credential for the log */
static char *wa_cred_tag(const void *id, size_t len)
{
    const unsigned char *p = (const unsigned char *)id;
    if (!p || !len)
        return dupstr("(none)");
    return dupprintf("%02x%02x%02x%02x.../%u", p[0], len > 1 ? p[1] : 0,
                     len > 2 ? p[2] : 0, len > 3 ? p[3] : 0, (unsigned)len);
}

static const char *wa_transport_names(DWORD t, char *buf, size_t size)
{
    static const struct { DWORD bit; const char *name; } names[] = {
        {WA_CTAP_TRANSPORT_USB, "usb"}, {WA_CTAP_TRANSPORT_NFC, "nfc"},
        {WA_CTAP_TRANSPORT_BLE, "ble"},
        {WA_CTAP_TRANSPORT_INTERNAL, "internal"},
        {WA_CTAP_TRANSPORT_HYBRID, "hybrid"},
        {WA_CTAP_TRANSPORT_SMART_CARD, "smartcard"},
    };
    buf[0] = '\0';
    for (size_t i = 0; i < lenof(names); i++)
        if (t & names[i].bit)
            snprintf(buf + strlen(buf), size - strlen(buf), "%s%s",
                     buf[0] ? "+" : "", names[i].name);
    if (!buf[0])
        snprintf(buf, size, t ? "0x%lx" : "any", (unsigned long)t);
    return buf;
}

static void wa_log_environment(void)
{
    char *product = NULL, *display = NULL, *build = NULL;
    DWORD ubr = 0;
    HKEY k = open_regkey_ro(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\"
                            "Windows NT\\CurrentVersion");
    if (k) {
        product = get_reg_sz(k, "ProductName");
        display = get_reg_sz(k, "DisplayVersion");
        build = get_reg_sz(k, "CurrentBuild");
        get_reg_dword(k, "UBR", &ubr);
        close_regkey(k);
    }
    char computer[MAX_COMPUTERNAME_LENGTH + 1] = "?";
    DWORD clen = sizeof(computer);
    GetComputerNameA(computer, &clen);
    wa_log("---- Pageant (built " __DATE__ " " __TIME__ ") on %s ----",
           computer);
    wa_log("Windows: %s%s%s, build %s.%lu%s",
           product ? product : "?", display && *display ? " " : "",
           display ? display : "",
           build ? build : "?", (unsigned long)ubr,
           GetSystemMetrics(SM_REMOTESESSION) ?
           "; Remote Desktop session" : "; console session");
    sfree(product);
    sfree(display);
    sfree(build);
}

static void wa_init(void)
{
    if (wa_initialised)
        return;
    wa_initialised = true;

    HMODULE webauthn_module = load_system32_dll("webauthn.dll");
    HMODULE bcrypt_module = load_system32_dll("bcrypt.dll");

    GET_WINDOWS_FUNCTION_NO_TYPECHECK(
        webauthn_module, WebAuthNGetApiVersionNumber);
    GET_WINDOWS_FUNCTION_NO_TYPECHECK(
        webauthn_module, WebAuthNAuthenticatorMakeCredential);
    GET_WINDOWS_FUNCTION_NO_TYPECHECK(
        webauthn_module, WebAuthNAuthenticatorGetAssertion);
    GET_WINDOWS_FUNCTION_NO_TYPECHECK(
        webauthn_module, WebAuthNFreeCredentialAttestation);
    GET_WINDOWS_FUNCTION_NO_TYPECHECK(
        webauthn_module, WebAuthNFreeAssertion);
    GET_WINDOWS_FUNCTION_NO_TYPECHECK(
        webauthn_module, WebAuthNGetCancellationId);
    GET_WINDOWS_FUNCTION_NO_TYPECHECK(
        webauthn_module, WebAuthNCancelCurrentOperation);
    GET_WINDOWS_FUNCTION_NO_TYPECHECK(
        webauthn_module, WebAuthNGetErrorName);
    GET_WINDOWS_FUNCTION_NO_TYPECHECK(
        webauthn_module,
        WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable);
    GET_WINDOWS_FUNCTION_NO_TYPECHECK(bcrypt_module, BCryptGenRandom);

    wa_log_init();
    wa_log_environment();

    if (!p_WebAuthNGetApiVersionNumber ||
        !p_WebAuthNAuthenticatorMakeCredential ||
        !p_WebAuthNAuthenticatorGetAssertion ||
        !p_WebAuthNFreeCredentialAttestation ||
        !p_WebAuthNFreeAssertion || !p_BCryptGenRandom) {
        wa_log("webauthn.dll %s: WebAuthn not usable",
               webauthn_module ? "lacks needed functions" : "not found");
        return;
    }

    wa_api_version = p_WebAuthNGetApiVersionNumber();
    wa_usable = (wa_api_version >= WA_API_VERSION_4);

    BOOL uvpa = FALSE;
    HRESULT uvhr = E_NOTIMPL;
    if (p_WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable)
        uvhr = p_WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(
            &uvpa);
    wa_log("WebAuthn API version %lu (%s); Windows Hello available "
           "here: %s (0x%08lX)", (unsigned long)wa_api_version,
           wa_usable ? "usable" : "too old, need 4",
           SUCCEEDED(uvhr) ? (uvpa ? "yes" : "no") : "unknown",
           (unsigned long)uvhr);
}

bool webauthn_available(void)
{
    wa_init();
    return wa_usable;
}

static bool wa_random(void *buf, size_t len)
{
    wa_init();
    if (!p_BCryptGenRandom)
        return false;
    return p_BCryptGenRandom(NULL, buf, (ULONG)len,
                             WA_BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

/* ----------------------------------------------------------------------
 * Miscellaneous helpers.
 */

/* The relying party ID for the credentials we create. Any string is
 * acceptable to the Windows API for a non-browser caller. */
#define WA_RP_ID "pageant"
#define WA_RP_NAME L"PuTTY Pageant"

#define WA_TIMEOUT_MS 120000
/* Over Remote Desktop, a WebAuthn call can hang far beyond its own
 * time limit (e.g. when the connection drops), and then not even
 * cancelling it makes it return. Pageant stops waiting for a call
 * after WA_STUCK_MS, or WA_ABANDON_MS after cancelling it. */
#define WA_STUCK_MS \
    wa_test_setting("PAGEANT_WEBAUTHN_TEST_STUCK_MS", WA_TIMEOUT_MS + 60000)
#define WA_ABANDON_MS \
    wa_test_setting("PAGEANT_WEBAUTHN_TEST_ABANDON_MS", 5000)
#define WA_WATCHDOG_PERIOD_MS 1000
enum { WA_STATE_RUNNING, WA_STATE_DONE, WA_STATE_ABANDONED };
#define WA_MAX_CRED_ID 1024
#define WA_CLIENT_DATA_MAX 256

static wchar_t *wa_dup_wide(const char *s, UINT codepage)
{
    int n = MultiByteToWideChar(codepage, 0, s, -1, NULL, 0);
    if (n <= 0) {
        wchar_t *w = snewn(1, wchar_t);
        w[0] = L'\0';
        return w;
    }
    wchar_t *w = snewn(n, wchar_t);
    MultiByteToWideChar(codepage, 0, s, -1, w, n);
    return w;
}

static char *wa_dup_narrow(const wchar_t *w)
{
    int n = WideCharToMultiByte(CP_ACP, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0)
        return dupstr("");
    char *s = snewn(n, char);
    WideCharToMultiByte(CP_ACP, 0, w, -1, s, n, NULL, NULL);
    return s;
}

static void wa_put_base64url(strbuf *sb, const unsigned char *data,
                             size_t len)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (size_t i = 0; i < len; i += 3) {
        unsigned long v = (unsigned long)data[i] << 16;
        size_t n = len - i;
        if (n > 1)
            v |= (unsigned long)data[i+1] << 8;
        if (n > 2)
            v |= data[i+2];
        put_byte(sb, alphabet[(v >> 18) & 63]);
        put_byte(sb, alphabet[(v >> 12) & 63]);
        if (n > 1)
            put_byte(sb, alphabet[(v >> 6) & 63]);
        if (n > 2)
            put_byte(sb, alphabet[v & 63]);
    }
}

/*
 * Make up a CollectedClientData JSON structure. Nothing ever checks
 * the signature it ends up being covered by (all the security comes
 * from the hmac-secret output), but we fill it in properly anyway.
 */
static bool wa_make_client_data(char *buf, size_t *len, const char *type)
{
    unsigned char challenge[32];
    if (!wa_random(challenge, sizeof(challenge)))
        return false;
    strbuf *sb = strbuf_new();
    put_fmt(sb, "{\"type\":\"%s\",\"challenge\":\"", type);
    wa_put_base64url(sb, challenge, sizeof(challenge));
    put_fmt(sb, "\",\"origin\":\"%s\",\"crossOrigin\":false}", WA_RP_ID);
    assert(sb->len < WA_CLIENT_DATA_MAX);
    memcpy(buf, sb->s, sb->len);
    *len = sb->len;
    strbuf_free(sb);
    return true;
}

/*
 * Return the public key blob with any certificate stripped off, so
 * that a key's WebAuthn binding doesn't depend on which (if any)
 * certificate it's currently loaded with.
 */
static strbuf *wa_base_pub(ptrlen pubblob)
{
    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, pubblob);
    ptrlen algname = get_string(src);
    const ssh_keyalg *alg = find_pubkey_alg_len(algname);
    if (alg && alg->is_certificate) {
        ssh_key *key = ssh_key_new_pub(alg, pubblob);
        if (key) {
            strbuf *base = strbuf_new();
            ssh_key_public_blob(ssh_key_base_key(key),
                                BinarySink_UPCAST(base));
            ssh_key_free(key);
            return base;
        }
    }
    return strbuf_dup(pubblob);
}

/* ----------------------------------------------------------------------
 * Storage of the unlock data in the registry.
 *
 * Each key gets a subkey of HKCU\Software\SimonTatham\PuTTY\
 * PageantWebAuthn, named after the hex SHA-256 of its base public
 * key blob. In it, the value "Data" holds the record described
 * below, and "Comment" is just for the benefit of a human looking at
 * the registry.
 *
 * A key can have several authenticators registered (e.g. a couple of
 * security keys and a phone). Each one has its own credential, and
 * hence produces its own hmac-secret output, so each one gets its own
 * encrypted copy of the passphrase.
 *
 * The record format, in SSH wire encoding:
 *
 *   header:
 *     string  "pageant-webauthn-v2"
 *     string  relying party ID (UTF-8)
 *     uint32  flags (WA_FLAG_UV: user verification is required)
 *     string  hmac-secret salt (32 bytes), shared by all entries
 *   uint32    number of entries (1 to WA_MAX_ENTRIES)
 *   then, for each entry:
 *     string  credential ID
 *     string  label (UTF-8), describing the authenticator to the user
 *     string  IV for AES-256-SDCTR (16 bytes)
 *     string  ciphertext, decrypting to:
 *               uint32 length, passphrase, zero padding to a
 *               multiple of 64 bytes
 *     string  HMAC-SHA-256 (32 bytes) of the encoded header, the
 *             encoded entry fields above, and the base public key
 *             blob as an SSH string
 *
 * The AES and HMAC keys of an entry are both derived from that
 * entry's hmac-secret output by HMAC-SHA-256 with fixed labels. Since
 * each entry's MAC covers only the header and itself, entries can be
 * added and removed without needing the other authenticators.
 */

#define WA_REG_SUBKEY "PageantWebAuthn"
#define WA_RECORD_MAGIC "pageant-webauthn-v2"
#define WA_FLAG_UV 1
#define WA_MAX_ENTRIES 16

static char *wa_key_regname(ptrlen base_pub)
{
    unsigned char hash[32];
    hash_simple(&ssh_sha256, base_pub, hash);
    char *name = snewn(65, char);
    for (size_t i = 0; i < 32; i++)
        sprintf(name + 2*i, "%02x", hash[i]);
    return name;
}

static strbuf *wa_load_record(ptrlen base_pub)
{
    char *name = wa_key_regname(base_pub);
    HKEY key = open_regkey_ro(HKEY_CURRENT_USER, PUTTY_REG_POS,
                              WA_REG_SUBKEY, name);
    sfree(name);
    if (!key)
        return NULL;

    strbuf *sb = NULL;
    DWORD type, size = 0;
    if (RegQueryValueEx(key, "Data", NULL, &type, NULL,
                        &size) == ERROR_SUCCESS &&
        type == REG_BINARY && size > 0 && size < 262144) {
        sb = strbuf_new_nm();
        void *p = strbuf_append(sb, size);
        if (RegQueryValueEx(key, "Data", NULL, &type, p,
                            &size) != ERROR_SUCCESS ||
            type != REG_BINARY) {
            strbuf_free(sb);
            sb = NULL;
        } else {
            strbuf_shrink_to(sb, size);
        }
    }
    close_regkey(key);
    return sb;
}

static bool wa_store_record(ptrlen base_pub, ptrlen data,
                            const char *comment)
{
    char *name = wa_key_regname(base_pub);
    HKEY key = create_regkey(HKEY_CURRENT_USER, PUTTY_REG_POS,
                             WA_REG_SUBKEY, name);
    sfree(name);
    if (!key)
        return false;
    bool ok = (RegSetValueEx(key, "Data", 0, REG_BINARY, data.ptr,
                             data.len) == ERROR_SUCCESS);
    if (ok && comment)
        put_reg_sz(key, "Comment", comment);
    close_regkey(key);
    return ok;
}

static bool wa_delete_record(ptrlen base_pub)
{
    char *name = wa_key_regname(base_pub);
    HKEY key = open_regkey_rw(HKEY_CURRENT_USER, PUTTY_REG_POS,
                              WA_REG_SUBKEY);
    bool toret = false;
    if (key) {
        toret = (RegDeleteKey(key, name) == ERROR_SUCCESS);
        close_regkey(key);
    }
    sfree(name);
    return toret;
}

typedef struct WaEntry {
    ptrlen cred_id, label, iv, ciphertext, mac;
    ptrlen macced;                     /* the entry minus its MAC */
    ptrlen whole;                      /* the whole encoded entry */
} WaEntry;

typedef struct WaRecord {
    ptrlen header;                     /* the whole encoded header */
    ptrlen rp_id;
    unsigned flags;
    ptrlen salt;
    size_t nentries;
    WaEntry entries[WA_MAX_ENTRIES];
} WaRecord;

static bool wa_parse_record(ptrlen data, WaRecord *r)
{
    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, data);
    if (!ptrlen_eq_string(get_string(src), WA_RECORD_MAGIC))
        return false;
    r->rp_id = get_string(src);
    r->flags = get_uint32(src);
    r->salt = get_string(src);
    r->header = make_ptrlen(data.ptr, src->pos);
    unsigned long n = get_uint32(src);
    if (get_err(src) || n == 0 || n > WA_MAX_ENTRIES ||
        r->rp_id.len == 0 || r->rp_id.len > 256 || r->salt.len != 32)
        return false;

    r->nentries = n;
    for (size_t i = 0; i < n; i++) {
        WaEntry *e = &r->entries[i];
        size_t start = src->pos;
        e->cred_id = get_string(src);
        e->label = get_string(src);
        e->iv = get_string(src);
        e->ciphertext = get_string(src);
        e->macced = make_ptrlen((const char *)data.ptr + start,
                                src->pos - start);
        e->mac = get_string(src);
        e->whole = make_ptrlen((const char *)data.ptr + start,
                               src->pos - start);
        if (get_err(src) ||
            e->cred_id.len == 0 || e->cred_id.len > WA_MAX_CRED_ID ||
            e->label.len > 256 || e->iv.len != 16 ||
            e->ciphertext.len == 0 || e->ciphertext.len % 64 ||
            e->mac.len != 32)
            return false;
    }
    if (get_avail(src))
        return false;
    return true;
}

static strbuf *wa_make_header(ptrlen rp_id, unsigned flags, ptrlen salt)
{
    strbuf *sb = strbuf_new_nm();
    put_stringz(sb, WA_RECORD_MAGIC);
    put_stringpl(sb, rp_id);
    put_uint32(sb, flags);
    put_stringpl(sb, salt);
    return sb;
}

static strbuf *wa_assemble_record(ptrlen header, const ptrlen *entries,
                                  size_t n)
{
    strbuf *sb = strbuf_new_nm();
    put_datapl(sb, header);
    put_uint32(sb, n);
    for (size_t i = 0; i < n; i++)
        put_datapl(sb, entries[i]);
    return sb;
}

static void wa_derive_keys(const unsigned char *secret,
                           unsigned char *enckey, unsigned char *mackey)
{
    ptrlen k = make_ptrlen(secret, WA_HMAC_SECRET_LENGTH);
    mac_simple(&ssh_hmac_sha256, k,
               PTRLEN_LITERAL(WA_RECORD_MAGIC " encryption key"), enckey);
    mac_simple(&ssh_hmac_sha256, k,
               PTRLEN_LITERAL(WA_RECORD_MAGIC " MAC key"), mackey);
}

static void wa_compute_mac(const unsigned char *mackey, ptrlen header,
                           ptrlen entry, ptrlen base_pub,
                           unsigned char *out)
{
    strbuf *sb = strbuf_new_nm();
    put_datapl(sb, header);
    put_datapl(sb, entry);
    put_stringpl(sb, base_pub);
    mac_simple(&ssh_hmac_sha256, make_ptrlen(mackey, 32),
               ptrlen_from_strbuf(sb), out);
    strbuf_free(sb);
}

static strbuf *wa_build_entry(
    ptrlen header, ptrlen base_pub, const unsigned char *secret,
    ptrlen cred_id, const char *label, const char *passphrase)
{
    unsigned char enckey[32], mackey[32], iv[16], mac[32];
    if (!wa_random(iv, sizeof(iv)))
        return NULL;
    wa_derive_keys(secret, enckey, mackey);

    strbuf *pt = strbuf_new_nm();
    size_t pplen = strlen(passphrase);
    put_uint32(pt, pplen);
    put_data(pt, passphrase, pplen);
    while (pt->len % 64)
        put_byte(pt, 0);

    ssh_cipher *cipher = ssh_cipher_new(&ssh_aes256_sdctr);
    ssh_cipher_setkey(cipher, enckey);
    ssh_cipher_setiv(cipher, iv);
    ssh_cipher_encrypt(cipher, pt->u, pt->len);
    ssh_cipher_free(cipher);

    strbuf *entry = strbuf_new_nm();
    put_stringpl(entry, cred_id);
    put_stringz(entry, label);
    put_string(entry, iv, sizeof(iv));
    put_stringpl(entry, ptrlen_from_strbuf(pt));
    wa_compute_mac(mackey, header, ptrlen_from_strbuf(entry), base_pub, mac);
    put_string(entry, mac, sizeof(mac));

    strbuf_free(pt);
    smemclr(enckey, sizeof(enckey));
    smemclr(mackey, sizeof(mackey));
    return entry;
}

static char *wa_decrypt_entry(ptrlen header, const WaEntry *e,
                              ptrlen base_pub, const unsigned char *secret)
{
    unsigned char enckey[32], mackey[32], mac[32];
    char *passphrase = NULL;

    wa_derive_keys(secret, enckey, mackey);
    wa_compute_mac(mackey, header, e->macced, base_pub, mac);
    if (!smemeq(mac, e->mac.ptr, 32))
        goto out;

    strbuf *pt = strbuf_dup_nm(e->ciphertext);
    ssh_cipher *cipher = ssh_cipher_new(&ssh_aes256_sdctr);
    ssh_cipher_setkey(cipher, enckey);
    ssh_cipher_setiv(cipher, e->iv.ptr);
    ssh_cipher_decrypt(cipher, pt->u, pt->len);
    ssh_cipher_free(cipher);

    BinarySource src[1];
    BinarySource_BARE_INIT_PL(src, ptrlen_from_strbuf(pt));
    size_t len = get_uint32(src);
    ptrlen pp = get_data(src, len);
    if (!get_err(src))
        passphrase = mkstr(pp);
    strbuf_free(pt);

  out:
    smemclr(enckey, sizeof(enckey));
    smemclr(mackey, sizeof(mackey));
    return passphrase;
}

/*
 * Rewrite a key's record without the entries for which 'drop' is
 * true, deleting the record entirely if none are left.
 */
static bool wa_rewrite_without(ptrlen base_pub, const WaRecord *r,
                               const bool *drop)
{
    ptrlen keep[WA_MAX_ENTRIES];
    size_t nkeep = 0;
    for (size_t i = 0; i < r->nentries; i++)
        if (!drop[i])
            keep[nkeep++] = r->entries[i].whole;

    if (nkeep == r->nentries)
        return false;                  /* nothing to do */
    if (nkeep == 0)
        return wa_delete_record(base_pub);

    strbuf *rec = wa_assemble_record(r->header, keep, nkeep);
    bool ok = wa_store_record(base_pub, ptrlen_from_strbuf(rec), NULL);
    strbuf_free(rec);
    return ok;
}

/* Load and parse the record for a key. On success, the caller must
 * free *base_pub and *data. */
static bool wa_load_parsed(ptrlen pubblob, strbuf **base_pub,
                           strbuf **data, WaRecord *r)
{
    *base_pub = wa_base_pub(pubblob);
    *data = wa_load_record(ptrlen_from_strbuf(*base_pub));
    if (*data && wa_parse_record(ptrlen_from_strbuf(*data), r))
        return true;
    if (*data)
        strbuf_free(*data);
    strbuf_free(*base_pub);
    *data = *base_pub = NULL;
    return false;
}

size_t webauthn_key_binding_count(ptrlen pubblob)
{
    strbuf *base_pub, *data;
    WaRecord r;
    if (!wa_load_parsed(pubblob, &base_pub, &data, &r))
        return 0;
    size_t n = r.nentries;
    strbuf_free(base_pub);
    strbuf_free(data);
    return n;
}

bool webauthn_key_has_binding(ptrlen pubblob)
{
    return webauthn_key_binding_count(pubblob) > 0;
}

bool webauthn_forget_binding(ptrlen pubblob)
{
    strbuf *base_pub = wa_base_pub(pubblob);
    bool toret = wa_delete_record(ptrlen_from_strbuf(base_pub));
    strbuf_free(base_pub);
    return toret;
}

char **webauthn_list_authenticators(ptrlen pubblob, size_t *n)
{
    strbuf *base_pub, *data;
    WaRecord r;
    *n = 0;
    if (!wa_load_parsed(pubblob, &base_pub, &data, &r))
        return NULL;
    char **labels = snewn(r.nentries, char *);
    for (size_t i = 0; i < r.nentries; i++)
        labels[i] = r.entries[i].label.len ?
            mkstr(r.entries[i].label) : dupstr("(unnamed authenticator)");
    *n = r.nentries;
    strbuf_free(base_pub);
    strbuf_free(data);
    return labels;
}

void webauthn_free_list(char **labels, size_t n)
{
    for (size_t i = 0; i < n; i++)
        sfree(labels[i]);
    sfree(labels);
}

bool webauthn_remove_authenticator(ptrlen pubblob, size_t index)
{
    strbuf *base_pub, *data;
    WaRecord r;
    if (!wa_load_parsed(pubblob, &base_pub, &data, &r))
        return false;
    bool toret = false;
    if (index < r.nentries) {
        bool drop[WA_MAX_ENTRIES] = { false };
        drop[index] = true;
        toret = wa_rewrite_without(ptrlen_from_strbuf(base_pub), &r, drop);
    }
    strbuf_free(base_pub);
    strbuf_free(data);
    return toret;
}

/*
 * Remember which entry the most recent successful unlock used, so
 * that if the passphrase it yielded turns out to be out of date, the
 * caller can get rid of that entry.
 */
static strbuf *last_unlock_base_pub = NULL, *last_unlock_cred_id = NULL;

static void wa_set_last_unlock(ptrlen base_pub, ptrlen cred_id)
{
    if (last_unlock_base_pub)
        strbuf_free(last_unlock_base_pub);
    if (last_unlock_cred_id)
        strbuf_free(last_unlock_cred_id);
    last_unlock_base_pub = strbuf_dup(base_pub);
    last_unlock_cred_id = strbuf_dup(cred_id);
}

bool webauthn_discard_last_unlock(ptrlen pubblob)
{
    if (!last_unlock_base_pub)
        return false;
    strbuf *base_pub, *data;
    WaRecord r;
    bool toret = false;
    if (wa_load_parsed(pubblob, &base_pub, &data, &r)) {
        if (ptrlen_eq_ptrlen(ptrlen_from_strbuf(base_pub),
                             ptrlen_from_strbuf(last_unlock_base_pub))) {
            bool drop[WA_MAX_ENTRIES] = { false };
            for (size_t i = 0; i < r.nentries; i++)
                drop[i] = ptrlen_eq_ptrlen(
                    r.entries[i].cred_id,
                    ptrlen_from_strbuf(last_unlock_cred_id));
            toret = wa_rewrite_without(ptrlen_from_strbuf(base_pub),
                                       &r, drop);
        }
        strbuf_free(base_pub);
        strbuf_free(data);
    }
    strbuf_free(last_unlock_base_pub);
    strbuf_free(last_unlock_cred_id);
    last_unlock_base_pub = last_unlock_cred_id = NULL;
    return toret;
}

/* ----------------------------------------------------------------------
 * The operations themselves.
 */

/*
 * WA_OP_CREATE makes a passkey on this computer that isn't yet tied
 * to any key, for WA_OP_ENROLL with 'existing' set to pick up later
 * (see webauthn_create_local_passkey).
 */
enum { WA_OP_UNLOCK, WA_OP_ENROLL, WA_OP_CREATE };
enum { WA_RESULT_OK, WA_RESULT_CANCELLED, WA_RESULT_ERROR };

typedef struct WebAuthnOp WebAuthnOp;
/*
 * The kinds of authenticator we tell apart, by the transport Windows
 * reports having used to register them. The name starts the
 * authenticator's label; 'hint' is what we later tell Windows about
 * how to reach it. (A security key registered over USB may well be
 * used over NFC next time, so those all get the same hint.)
 *
 * Windows Hello gets no hint at all. Windows always looks for its own
 * platform credentials anyway; and over Remote Desktop, a credential
 * marked 'internal' turned out to make the client computer's Windows
 * Hello refuse a passkey it had just created (NotAllowedError), while
 * the same request without the hint works. Phones do need theirs:
 * without it, Windows may offer only a security key.
 */
#define WA_SECURITY_KEY_TRANSPORTS \
    (WA_CTAP_TRANSPORT_USB | WA_CTAP_TRANSPORT_NFC | WA_CTAP_TRANSPORT_BLE)
static const struct {
    DWORD transport;
    const char *name;
    DWORD hint;
} wa_kinds[] = {
    {WA_CTAP_TRANSPORT_HYBRID, "Phone / tablet", WA_CTAP_TRANSPORT_HYBRID},
    {WA_CTAP_TRANSPORT_INTERNAL, "Windows Hello", 0},
    {WA_CTAP_TRANSPORT_USB, "USB security key", WA_SECURITY_KEY_TRANSPORTS},
    {WA_CTAP_TRANSPORT_NFC, "NFC security key", WA_SECURITY_KEY_TRANSPORTS},
    {WA_CTAP_TRANSPORT_BLE, "Bluetooth security key",
     WA_SECURITY_KEY_TRANSPORTS},
    {WA_CTAP_TRANSPORT_SMART_CARD, "Smart card",
     WA_CTAP_TRANSPORT_SMART_CARD},
};

/* Transport hint for a credential registered over 'transport'. Zero
 * (meaning no restriction) if we don't know. */
static DWORD wa_hint_for_transport(DWORD transport)
{
    for (size_t i = 0; i < lenof(wa_kinds); i++)
        if (transport & wa_kinds[i].transport)
            return wa_kinds[i].hint;
    return 0;
}

/* The same, recovered from a label made by wa_make_label. Without
 * these hints, Windows may offer only a security key for a credential
 * that lives on a phone. */
static DWORD wa_hint_for_label(ptrlen label)
{
    for (size_t i = 0; i < lenof(wa_kinds); i++) {
        ptrlen tail;
        if (ptrlen_startswith(label, ptrlen_from_asciz(wa_kinds[i].name),
                              &tail) &&
            (tail.len == 0 || *(const char *)tail.ptr == ','))
            return wa_kinds[i].hint;
    }
    return 0;
}

/*
 * Ways of asking Windows for the PRF (hmac-secret) output. Pageant
 * normally uses the first; 'pageant --webauthn-create-passkey' tries
 * them in turn, to find one that the local Windows Hello answers.
 */
enum {
    WA_PRF_V6,              /* options v6, PRF input as the global salt */
    WA_PRF_V8,              /* options v8, the same */
    WA_PRF_V8_PERCRED,      /* options v8, PRF input for the credential */
    WA_PRF_V8_RAW,          /* options v8, raw hmac-secret salt */
    WA_PRF_NVARIANTS
};
static const char *const wa_prf_variant_names[WA_PRF_NVARIANTS] = {
    "options v6, PRF input",
    "options v8, PRF input",
    "options v8, PRF input for this credential",
    "options v8, raw hmac-secret salt",
};

struct WebAuthnOp {
    int kind;

    /*
     * Parameters for the subthread. Set up by the main thread before
     * the subthread starts, and not modified by it until the
     * subthread has finished. (The credential IDs they point to live
     * in record_data, or in new_cred_id.)
     */
    HWND hwnd;
    wchar_t *rp_id;
    wchar_t *user_name, *user_display_name;
    unsigned char user_id[32];
    bool uv;
    unsigned char salt[32];
    char create_cd[WA_CLIENT_DATA_MAX], get_cd[WA_CLIENT_DATA_MAX];
    size_t create_cd_len, get_cd_len;
    GUID cancel_id;
    bool have_cancel_id;
    WA_CREDENTIAL allow[WA_MAX_ENTRIES];      /* for the assertion */
    DWORD allow_transports[WA_MAX_ENTRIES];   /* hints to go with them */
    DWORD nallow;
    WA_CREDENTIAL_EX exclude[WA_MAX_ENTRIES]; /* for enrolment */
    WA_CREDENTIAL_EX *exclude_ptrs[WA_MAX_ENTRIES];
    DWORD nexclude;

    /* Set by the main thread to tell the subthread to give up. */
    volatile LONG cancelled;

    /* GetTickCount() (made non-zero) when the subthread's current
     * WebAuthn API call started, or 0 between calls. */
    volatile LONG call_tick;
    /* Which side let go of the operation first: the subthread, by
     * finishing (WA_STATE_DONE), or the main thread, by giving up on
     * a WebAuthn call that never returned (WA_STATE_ABANDONED). */
    volatile LONG state;
    /* References: the main thread's, plus the subthread's while it
     * runs. An abandoned subthread frees the operation when it ends. */
    volatile LONG refs;

    /* Results from the subthread. */
    HRESULT hr;
    const char *failed_step;
    unsigned char new_cred_id[WA_MAX_CRED_ID];   /* enrolment */
    DWORD new_cred_id_len;
    DWORD transport;
    DWORD created_tick;          /* GetTickCount() when it was created */
    unsigned char used_cred_id[WA_MAX_CRED_ID];  /* assertion */
    DWORD used_cred_id_len;
    bool got_secret;
    unsigned char secret[WA_HMAC_SECRET_LENGTH];
    bool secret_all_zero;      /* the authenticator returned zeroes */
    bool secret_unstable;      /* a repeated request gave another one */
    bool probe_without_salt;   /* diagnostic assertion without PRF */
    bool hello_no_prf;         /* Hello works, but not with PRF */
    bool existing;             /* enrol a passkey the user picks */
    bool already_registered;   /* ... which turned out to be ours */
    DWORD assert_transport;    /* transport the assertion used */
    int prf_variant;           /* WA_PRF_*: how to ask for the output */
    unsigned char raw_salt[WA_HMAC_SECRET_LENGTH]; /* op->salt as PRF
                                                    * input, hashed */
    bool att_secret_given;     /* PRF output came with the attestation */
    unsigned char att_secret[WA_HMAC_SECRET_LENGTH];
    bool prf_tried[WA_PRF_NVARIANTS], prf_worked[WA_PRF_NVARIANTS];
    int prf_good;              /* the variant that worked, or -1 */
    char *create_note;         /* for the user, after WA_OP_CREATE */

    /* Main-thread-only state. */
    HANDLE thread, done_event;
    UINT_PTR watchdog;               /* SetTimer id */
    DWORD cancel_tick;               /* when webauthn_cancel() was called */
    bool stuck;                      /* Windows didn't answer in time */
    HandleWait *hw;
    strbuf *base_pub;
    strbuf *record_data;             /* existing record, if any */
    WaRecord record;                 /* ptrlens into record_data */
    char *rp_id_utf8;
    unsigned flags;
    char *passphrase, *comment;      /* WA_OP_ENROLL only */
    webauthn_unlock_cb_t unlock_cb;
    webauthn_enroll_cb_t enroll_cb;
    void *cbctx;
};

static WebAuthnOp *current_op = NULL;

bool webauthn_busy(void)
{
    return current_op != NULL;
}

void webauthn_cancel(void)
{
    if (!current_op)
        return;
    wa_log("Pageant is cancelling the current WebAuthn operation");
    InterlockedExchange(&current_op->cancelled, 1);
    if (!current_op->cancel_tick)
        current_op->cancel_tick = GetTickCount() | 1;
    if (current_op->have_cancel_id && p_WebAuthNCancelCurrentOperation)
        p_WebAuthNCancelCurrentOperation(&current_op->cancel_id);
}

/* Log which key an operation is for, and its authenticators */
static void wa_log_start(const char *what, WebAuthnOp *op)
{
    char *name = wa_key_regname(ptrlen_from_strbuf(op->base_pub));
    name[16] = '\0';
    wa_log("== %s for key %s..., %u registered authenticator(s)", what,
           name, op->record_data ? (unsigned)op->record.nentries : 0);
    sfree(name);
    if (op->record_data) {
        for (size_t i = 0; i < op->record.nentries; i++) {
            const WaEntry *e = &op->record.entries[i];
            char *tag = wa_cred_tag(e->cred_id.ptr, e->cred_id.len);
            wa_log("   %u: %.*s, credential %s", (unsigned)i + 1,
                   PTRLEN_PRINTF(e->label), tag);
            sfree(tag);
        }
    }
}

static void wa_op_free(WebAuthnOp *op)
{
    /* The subthread of an abandoned operation may still be using it,
     * and then frees it itself when Windows finally lets it go. */
    if (InterlockedDecrement(&op->refs) > 0)
        return;
    sfree(op->rp_id);
    sfree(op->rp_id_utf8);
    sfree(op->user_name);
    sfree(op->user_display_name);
    if (op->base_pub)
        strbuf_free(op->base_pub);
    if (op->record_data)
        strbuf_free(op->record_data);
    if (op->passphrase)
        burnstr(op->passphrase);
    sfree(op->comment);
    sfree(op->create_note);
    smemclr(op, sizeof(*op));
    sfree(op);
}

static WebAuthnOp *wa_op_new(int kind, ptrlen pubblob)
{
    WebAuthnOp *op = snew(WebAuthnOp);
    memset(op, 0, sizeof(*op));
    op->refs = 1;
    op->kind = kind;
    op->prf_good = -1;
    op->base_pub = wa_base_pub(pubblob);
    op->hr = S_OK;

    /*
     * The Windows security dialog is displayed relative to the window
     * we pass in. Pageant's own windows are mostly hidden, and the
     * prompt is usually triggered by the user doing something in
     * another application (e.g. an SSH client), so the foreground
     * window is the most sensible choice, as other users of
     * webauthn.dll outside a browser also do.
     */
    op->hwnd = GetForegroundWindow();
    if (!op->hwnd)
        op->hwnd = GetTopWindow(NULL);

    if (p_WebAuthNGetCancellationId &&
        SUCCEEDED(p_WebAuthNGetCancellationId(&op->cancel_id)))
        op->have_cancel_id = true;

    /* Load any existing record for this key */
    op->record_data = wa_load_record(ptrlen_from_strbuf(op->base_pub));
    if (op->record_data &&
        !wa_parse_record(ptrlen_from_strbuf(op->record_data), &op->record)) {
        strbuf_free(op->record_data);
        op->record_data = NULL;
    }

    return op;
}

static void wa_fail(WebAuthnOp *op, HRESULT hr, const char *step)
{
    op->hr = hr;
    op->failed_step = step;
}

static char *wa_error_name(HRESULT hr);

/* Log a failed WebAuthn call: Windows' error name says much more than
 * the HRESULT, and the time taken tells an immediate refusal apart
 * from one after the user has interacted with the dialog. */
static void wa_log_failure(const char *call, HRESULT hr, DWORD t0)
{
    char *name = wa_error_name(hr);
    wa_log("%s failed after %lu ms: %s (0x%08lX)", call,
           (unsigned long)(GetTickCount() - t0),
           name ? name : win_strerror(hr), (unsigned long)hr);
    sfree(name);
}

/*
 * Remote Desktop. In an RDP session, webauthn.dll passes our calls to
 * the client computer (MS-RDPEWA), if the client allows it. That has
 * some quirks, which we work around:
 *
 *  - A call made straight after another may be refused with
 *    RPC_S_CALL_IN_PROGRESS, while the client is still finishing the
 *    previous one. We wait and retry.
 *
 *  - The secret arrives via the redirection, so before relying on it
 *    we check that a repeated request returns the same one.
 *
 * Also (in any session) Windows Hello doesn't offer a passkey it has
 * only just created: the assertion that follows the creation has to
 * wait a while.
 */
#define WA_RPC_S_CALL_IN_PROGRESS ((HRESULT)0x800706FFL)
#define WA_BUSY_RETRIES 5
#define WA_BUSY_DELAY_MS 2000
#define WA_REPEAT_DELAY_MS 2000
#define WA_HELLO_DELAY_MS \
    wa_test_setting("PAGEANT_WEBAUTHN_TEST_HELLO_MS", 30000)

/* Test hooks, for exercising these paths under Wine */
static DWORD wa_test_setting(const char *name, DWORD dflt)
{
    char buf[32];
    DWORD n = GetEnvironmentVariableA(name, buf, sizeof(buf));
    return (n && n < sizeof(buf)) ? (DWORD)strtoul(buf, NULL, 10) : dflt;
}

bool webauthn_remote_session(void)
{
    return GetSystemMetrics(SM_REMOTESESSION) != 0 ||
        wa_test_setting("PAGEANT_WEBAUTHN_TEST_RDP", 0) != 0;
}
#define wa_remote_session webauthn_remote_session

/* Wait in the subthread; false if the operation was cancelled */
static bool wa_sleep(WebAuthnOp *op, DWORD ms)
{
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < ms) {
        if (op->cancelled)
            return false;
        Sleep(100);
    }
    return !op->cancelled;
}

/* Should a failed call be retried, because WebAuthn is still busy
 * with the previous one? Waits if so. */
static bool wa_busy_retry(WebAuthnOp *op, const char *call, HRESULT hr,
                          int attempt)
{
    if (hr != WA_RPC_S_CALL_IN_PROGRESS || attempt >= WA_BUSY_RETRIES ||
        op->cancelled)
        return false;
    wa_log("%s: the previous WebAuthn call is still in progress "
           "(0x%08lX), retry %d/%d in %d ms", call, (unsigned long)hr,
           attempt, WA_BUSY_RETRIES - 1, WA_BUSY_DELAY_MS);
    return wa_sleep(op, WA_BUSY_DELAY_MS);
}

/*
 * Wait for Windows Hello to make a new passkey usable, showing a
 * countdown (with a Cancel button) so the user knows that a second
 * prompt is coming.
 */
typedef HRESULT (WINAPI *wa_TaskDialogIndirect_t)(
    const TASKDIALOGCONFIG *, int *, int *, BOOL *);

struct wa_wait_ctx {
    WebAuthnOp *op;
    DWORD t0, ms;
    bool shown, finished;
};

static HRESULT CALLBACK wa_wait_callback(HWND hwnd, UINT msg, WPARAM wParam,
                                         LPARAM lParam, LONG_PTR ref)
{
    struct wa_wait_ctx *w = (struct wa_wait_ctx *)ref;
    if (msg == TDN_CREATED) {
        w->shown = true;
        SendMessage(hwnd, TDM_SET_PROGRESS_BAR_RANGE, 0,
                    MAKELPARAM(0, w->ms / 1000));
        SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE);
        SetForegroundWindow(hwnd);
    } else if (msg == TDN_TIMER) {
        DWORD elapsed = GetTickCount() - w->t0;
        if (elapsed >= w->ms || w->op->cancelled) {
            w->finished = elapsed >= w->ms;
            SendMessage(hwnd, TDM_CLICK_BUTTON, IDCANCEL, 0);
        } else {
            SendMessage(hwnd, TDM_SET_PROGRESS_BAR_POS, elapsed / 1000, 0);
        }
    }
    return S_OK;
}

static bool wa_hr_is_cancellation(HRESULT hr);
static bool wa_thread_get_assertion(WebAuthnOp *op);

/*
 * Windows Hello on some Windows 11 computers makes passkeys and uses
 * them, but refuses every request for their PRF output, with
 * NTE_BAD_KEY_STATE (0x8009000B) in its own WebAuthN event log - even
 * for a passkey that gave PRF output when it was created. Re-creating
 * the Windows Hello key container is reported to cure it.
 */
static char *wa_hello_defect_hint(bool here)
{
    const char *where = here ? "this computer" : "that computer";
    return dupprintf(
        "On some Windows 11 computers, Windows Hello has a defect that "
        "makes it refuse this for every passkey (error 0x8009000B in the "
        "Microsoft-Windows-WebAuthN/Operational event log of %s). "
        "Re-creating Windows Hello's keys is reported to fix it: on %s, "
        "run 'certutil -DeleteHelloContainer' (not as administrator), sign "
        "out, sign in with the account password, and set up the PIN and "
        "fingerprint again. Note that this deletes all passkeys kept in "
        "Windows Hello on %s (Settings, Accounts, Passkeys lists them).",
        where, where, where);
}

/*
 * Windows Hello can go on refusing a passkey it has only just created
 * for longer than we waited: over Remote Desktop, Windows just says to
 * sign in with a passkey, and offers Retry. Rather than throw the new
 * credential away, let the user try again, and log how long it took.
 */
#define WA_HELLO_RETRIES 10

static bool wa_retry_new_hello(WebAuthnOp *op, int attempt)
{
    unsigned long secs = (GetTickCount() - op->created_tick) / 1000;
    char *msg = dupprintf(
        "Windows Hello did not let Pageant use the passkey it created "
        "%lu seconds ago.\n\n"
        "Windows Hello sometimes needs a while before it offers a new "
        "passkey%s. Wait a little, then press Retry and confirm with "
        "Windows Hello again.\n\n"
        "Cancel gives up, and the new passkey is not added.", secs,
        wa_remote_session() ? " (longer over Remote Desktop)" : "");
    int r = MessageBoxA(NULL, msg, "Pageant WebAuthn",
                        MB_RETRYCANCEL | MB_ICONWARNING | MB_TOPMOST |
                        MB_SETFOREGROUND);
    sfree(msg);
    wa_log("the new Windows Hello passkey was refused %lu s after its "
           "creation (attempt %d); user chose %s", secs, attempt,
           r == IDRETRY ? "Retry" : "Cancel");
    return r == IDRETRY && !op->cancelled;
}

/*
 * When the new Hello passkey is refused, find out whether Windows Hello
 * can use it at all, by asking for an assertion without the PRF salt.
 * If that works, the trouble is the PRF value, and waiting won't help.
 * Returns 1 if the passkey worked without PRF, 0 if it didn't, or -1
 * if the user declined to try.
 */
static int wa_probe_hello_without_prf(WebAuthnOp *op)
{
    int r = MessageBoxA(
        NULL, "Windows Hello did not give Pageant the hmac-secret (PRF) "
        "value it needs from the new passkey.\n\nTo find out why, Pageant "
        "will now ask Windows Hello to use the passkey without it. Please "
        "confirm with Windows Hello once more.", "Pageant WebAuthn",
        MB_OKCANCEL | MB_ICONINFORMATION | MB_TOPMOST | MB_SETFOREGROUND);
    if (r != IDOK || op->cancelled) {
        wa_log("diagnostic assertion without PRF: skipped by the user");
        return -1;
    }
    HRESULT saved_hr = op->hr;
    const char *saved_step = op->failed_step;
    op->hr = S_OK;
    op->probe_without_salt = true;
    bool worked = wa_thread_get_assertion(op);
    op->probe_without_salt = false;
    op->got_secret = false;
    smemclr(op->secret, sizeof(op->secret));
    wa_log("diagnostic assertion without PRF: %s", worked ?
           "WORKED - Windows Hello can use the passkey, but not with PRF" :
           "failed too - the passkey itself is not usable (yet)");
    op->hr = saved_hr;
    op->failed_step = saved_step;
    return worked ? 1 : 0;
}

static bool wa_wait_for_hello(WebAuthnOp *op)
{
    wa_log("Windows Hello created the passkey: waiting %d s before "
           "using it", (int)(WA_HELLO_DELAY_MS / 1000));

    HMODULE comctl = LoadLibraryA("comctl32.dll");
    wa_TaskDialogIndirect_t tdi = comctl ? (wa_TaskDialogIndirect_t)
        (void *)GetProcAddress(comctl, "TaskDialogIndirect") : NULL;
    if (!tdi) {
        wa_log("(no TaskDialogIndirect: waiting without a countdown)");
        return wa_sleep(op, WA_HELLO_DELAY_MS);
    }

    struct wa_wait_ctx w;
    w.op = op;
    w.t0 = GetTickCount();
    w.ms = WA_HELLO_DELAY_MS;
    w.shown = w.finished = false;

    TASKDIALOGCONFIG tc;
    memset(&tc, 0, sizeof(tc));
    tc.cbSize = sizeof(tc);
    tc.dwFlags = TDF_SHOW_PROGRESS_BAR | TDF_CALLBACK_TIMER;
    tc.dwCommonButtons = TDCBF_CANCEL_BUTTON;
    tc.pszWindowTitle = L"Pageant WebAuthn";
    tc.pszMainIcon = TD_INFORMATION_ICON;
    tc.pszMainInstruction = L"Windows Hello is setting up the new passkey";
    tc.pszContent = wa_remote_session() ?
        L"Windows Hello can only use a new passkey about 30 seconds "
        L"after creating it. Then Windows will ask you to confirm with "
        L"Windows Hello twice more (over Remote Desktop, Pageant checks "
        L"that it gets the same answer both times). If Windows says it "
        L"can't find the passkey, wait a few seconds and press Retry." :
        L"Windows Hello can only use a new passkey about 30 seconds "
        L"after creating it. Then Windows will ask you to confirm with "
        L"Windows Hello once more, so that Pageant can finish setting "
        L"it up.";
    tc.pfCallback = wa_wait_callback;
    tc.lpCallbackData = (LONG_PTR)&w;

    int button = 0;
    HRESULT hr = tdi(&tc, &button, NULL, NULL);
    if (FAILED(hr) || !w.shown) {
        wa_log("(countdown window not shown: 0x%08lX; waiting without it)",
               (unsigned long)hr);
        DWORD elapsed = GetTickCount() - w.t0;
        return wa_sleep(op, elapsed < w.ms ? w.ms - elapsed : 0);
    }
    if (!w.finished && !op->cancelled && button == IDCANCEL) {
        wa_log("user cancelled the wait for Windows Hello");
        InterlockedExchange(&op->cancelled, 1);
    }
    return !op->cancelled;
}

static bool wa_thread_make_credential(WebAuthnOp *op)
{
    if (op->cancelled) {
        wa_fail(op, NTE_USER_CANCELLED, "creating a credential");
        return false;
    }

    WA_RP_ENTITY_INFORMATION rp;
    memset(&rp, 0, sizeof(rp));
    rp.dwVersion = WA_RP_ENTITY_INFORMATION_VERSION_1;
    rp.pwszId = op->rp_id;
    rp.pwszName = WA_RP_NAME;

    WA_USER_ENTITY_INFORMATION user;
    memset(&user, 0, sizeof(user));
    user.dwVersion = WA_USER_ENTITY_INFORMATION_VERSION_1;
    user.cbId = sizeof(op->user_id);
    user.pbId = op->user_id;
    user.pwszName = op->user_name;
    user.pwszDisplayName = op->user_display_name;

    WA_COSE_CREDENTIAL_PARAMETER params[3];
    static const LONG algs[3] = {
        WA_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
        WA_COSE_ALGORITHM_EDDSA,
        WA_COSE_ALGORITHM_RSASSA_PKCS1_V1_5_WITH_SHA256,
    };
    for (size_t i = 0; i < lenof(params); i++) {
        params[i].dwVersion = WA_COSE_CREDENTIAL_PARAMETER_VERSION_1;
        params[i].pwszCredentialType = WA_CREDENTIAL_TYPE_PUBLIC_KEY;
        params[i].lAlg = algs[i];
    }
    WA_COSE_CREDENTIAL_PARAMETERS cparams;
    cparams.cCredentialParameters = lenof(params);
    cparams.pCredentialParameters = params;

    WA_CLIENT_DATA cd;
    cd.dwVersion = WA_CLIENT_DATA_VERSION_1;
    cd.cbClientDataJSON = op->create_cd_len;
    cd.pbClientDataJSON = (PBYTE)op->create_cd;
    cd.pwszHashAlgId = WA_HASH_ALGORITHM_SHA_256;

    BOOL hmac_secret = TRUE;
    WA_EXTENSION ext;
    ext.pwszExtensionIdentifier = WA_EXTENSIONS_IDENTIFIER_HMAC_SECRET;
    ext.cbExtension = sizeof(hmac_secret);
    ext.pvExtension = &hmac_secret;

    /* Don't let the same authenticator be registered twice */
    WA_CREDENTIAL_LIST exclude;
    exclude.cCredentials = op->nexclude;
    exclude.ppCredentials = op->exclude_ptrs;

    WA_MAKE_CREDENTIAL_OPTIONS opts;
    memset(&opts, 0, sizeof(opts));
    opts.dwVersion = (wa_api_version >= WA_API_VERSION_6 ?
                      WA_MAKE_CREDENTIAL_OPTIONS_VERSION_6 :
                      WA_MAKE_CREDENTIAL_OPTIONS_VERSION_5);
    opts.dwTimeoutMilliseconds = WA_TIMEOUT_MS;
    opts.Extensions.cExtensions = 1;
    opts.Extensions.pExtensions = &ext;
    /*
     * A local passkey for Remote Desktop use is for Windows Hello.
     * Otherwise any authenticator will do - over Remote Desktop too:
     * Windows Hello of the client computer can make a passkey there
     * that gives PRF output (unless that Windows Hello has the defect
     * described at wa_hello_defect_hint).
     */
    opts.dwAuthenticatorAttachment =
        op->kind == WA_OP_CREATE ? WA_AUTHENTICATOR_ATTACHMENT_PLATFORM :
        WA_AUTHENTICATOR_ATTACHMENT_ANY;
    /*
     * Ask for a discoverable credential (a 'passkey'), as browsers
     * and the KeePass passkey plugin do: Windows Hello gives PRF
     * output for passkeys. The user handle is a hash of the public
     * key, so registering the same key again reuses the same slot on
     * a security key.
     */
    opts.bRequireResidentKey = TRUE;
    opts.bPreferResidentKey = TRUE;
    opts.dwUserVerificationRequirement =
        (op->uv ? WA_USER_VERIFICATION_REQUIREMENT_REQUIRED :
         WA_USER_VERIFICATION_REQUIREMENT_DISCOURAGED);
    opts.dwAttestationConveyancePreference =
        WA_ATTESTATION_CONVEYANCE_PREFERENCE_NONE;
    opts.pCancellationId = op->have_cancel_id ? &op->cancel_id : NULL;
    opts.pExcludeCredentialList = op->nexclude ? &exclude : NULL;
    /* Newer API versions use bEnablePrf to ask platform and hybrid
     * authenticators for PRF support; on CTAP security keys it means
     * the same as the hmac-secret extension. */
    opts.bEnablePrf = TRUE;
    /*
     * For a local Windows Hello passkey, also ask for the PRF output
     * straight away, as browsers do: on Windows versions whose Hello
     * supports PRF at all, this is the most standard way to ask, and
     * the answer tells us whether it does.
     */
    WA_HMAC_SECRET_SALT prf_eval;
    memset(&prf_eval, 0, sizeof(prf_eval));
    if (op->kind == WA_OP_CREATE && wa_api_version >= WA_API_VERSION_8) {
        opts.dwVersion = WA_MAKE_CREDENTIAL_OPTIONS_VERSION_8;
        prf_eval.cbFirst = sizeof(op->salt);
        prf_eval.pbFirst = op->salt;
        opts.pPRFGlobalEval = &prf_eval;
    }

    wa_log("MakeCredential: rp \"%s\", options v%lu, uv %s, "
           "excluding %lu existing credential(s), hmac-secret+prf "
           "requested%s, discoverable (resident key) required, "
           "attachment: %s",
           op->rp_id_utf8, (unsigned long)opts.dwVersion,
           op->uv ? "required" : "discouraged", (unsigned long)op->nexclude,
           opts.pPRFGlobalEval ? ", PRF evaluation on creation requested" :
           "",
           opts.dwAuthenticatorAttachment ==
           WA_AUTHENTICATOR_ATTACHMENT_PLATFORM ? "platform (Windows Hello)" :
           opts.dwAuthenticatorAttachment ==
           WA_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM ?
           "cross-platform (no Windows Hello)" : "any");
    DWORD t0;
    WA_CREDENTIAL_ATTESTATION *att = NULL;
    HRESULT hr;
    for (int attempt = 1;; attempt++) {
        t0 = GetTickCount();
        att = NULL;
        InterlockedExchange(&op->call_tick, (LONG)(t0 | 1));
        hr = p_WebAuthNAuthenticatorMakeCredential(
            op->hwnd, &rp, &user, &cparams, &cd, &opts, &att);
        InterlockedExchange(&op->call_tick, 0);
        if (!wa_busy_retry(op, "MakeCredential", hr, attempt))
            break;
        if (att)
            p_WebAuthNFreeCredentialAttestation(att);
    }
    if (FAILED(hr) || !att) {
        wa_log_failure("MakeCredential", FAILED(hr) ? hr : E_FAIL, t0);
        wa_fail(op, FAILED(hr) ? hr : E_FAIL, "creating a credential");
        if (att)
            p_WebAuthNFreeCredentialAttestation(att);
        return false;
    }

    if (!att->pbCredentialId || att->cbCredentialId == 0 ||
        att->cbCredentialId > WA_MAX_CRED_ID) {
        wa_fail(op, E_UNEXPECTED, "creating a credential");
        p_WebAuthNFreeCredentialAttestation(att);
        return false;
    }

    memcpy(op->new_cred_id, att->pbCredentialId, att->cbCredentialId);
    op->new_cred_id_len = att->cbCredentialId;
    op->created_tick = GetTickCount();
    if (att->dwVersion >= WA_CREDENTIAL_ATTESTATION_VERSION_3)
        op->transport = att->dwUsedTransport;
    {
        /* Did the authenticator agree to hmac-secret? */
        const char *hs = "not reported";
        if (att->dwVersion >= 2) {
            for (DWORD i = 0; i < att->Extensions.cExtensions; i++) {
                WA_EXTENSION *e = &att->Extensions.pExtensions[i];
                if (e->pwszExtensionIdentifier &&
                    !wcscmp(e->pwszExtensionIdentifier,
                            WA_EXTENSIONS_IDENTIFIER_HMAC_SECRET) &&
                    e->cbExtension == sizeof(BOOL) && e->pvExtension)
                    hs = *(BOOL *)e->pvExtension ? "yes" : "NO";
            }
        }
        char tbuf[64];
        char *tag = wa_cred_tag(op->new_cred_id, op->new_cred_id_len);
        wa_log("MakeCredential OK after %lu ms: attestation v%lu, "
               "transport %s, credential %s, hmac-secret enabled: %s, "
               "resident key: %s, PRF enabled: %s, PRF output: %s",
               (unsigned long)(GetTickCount() - t0),
               (unsigned long)att->dwVersion,
               att->dwVersion >= WA_CREDENTIAL_ATTESTATION_VERSION_3 ?
               wa_transport_names(op->transport, tbuf, sizeof(tbuf)) :
               "not reported", tag, hs,
               att->dwVersion < 4 ? "not reported" :
               att->bResidentKey ? "yes" : "NO",
               att->dwVersion < 5 ? "not reported" :
               att->bPrfEnabled ? "yes" : "NO",
               att->dwVersion < 7 ? "not reported" :
               !att->pHmacSecret ? "none" :
               att->pHmacSecret->cbFirst == WA_HMAC_SECRET_LENGTH &&
               att->pHmacSecret->pbFirst ? "present (32 bytes)" :
               "malformed");
        sfree(tag);
        if (att->dwVersion >= 7 && att->pHmacSecret &&
            att->pHmacSecret->pbFirst &&
            att->pHmacSecret->cbFirst == WA_HMAC_SECRET_LENGTH) {
            memcpy(op->att_secret, att->pHmacSecret->pbFirst,
                   WA_HMAC_SECRET_LENGTH);
            SecureZeroMemory(att->pHmacSecret->pbFirst,
                             WA_HMAC_SECRET_LENGTH);
            op->att_secret_given = true;
        }
    }
    p_WebAuthNFreeCredentialAttestation(att);

    /* Now the assertion must use exactly the new credential */
    op->allow[0].dwVersion = WA_CREDENTIAL_VERSION_1;
    op->allow[0].cbId = op->new_cred_id_len;
    op->allow[0].pbId = op->new_cred_id;
    op->allow[0].pwszCredentialType = WA_CREDENTIAL_TYPE_PUBLIC_KEY;
    op->allow_transports[0] = wa_hint_for_transport(op->transport);
    op->nallow = 1;
    return true;
}

static bool wa_thread_get_assertion(WebAuthnOp *op)
{
    if (op->cancelled) {
        wa_fail(op, NTE_USER_CANCELLED, "using the credential");
        return false;
    }

    int variant = op->prf_variant;
    if (variant != WA_PRF_V6 && wa_api_version < WA_API_VERSION_8)
        variant = WA_PRF_V6;

    WA_HMAC_SECRET_SALT salt;
    memset(&salt, 0, sizeof(salt));
    salt.cbFirst = sizeof(op->salt);
    salt.pbFirst = (variant == WA_PRF_V8_RAW ? op->raw_salt : op->salt);

    WA_HMAC_SECRET_SALT_VALUES salt_values;
    memset(&salt_values, 0, sizeof(salt_values));
    WA_CRED_WITH_HMAC_SECRET_SALT cred_salt;
    if (variant == WA_PRF_V8_PERCRED && op->nallow == 1) {
        cred_salt.cbCredID = op->allow[0].cbId;
        cred_salt.pbCredID = op->allow[0].pbId;
        cred_salt.pHmacSecretSalt = &salt;
        salt_values.cCredWithHmacSecretSaltList = 1;
        salt_values.pCredWithHmacSecretSaltList = &cred_salt;
    } else {
        salt_values.pGlobalHmacSalt = &salt;
    }

    WA_CLIENT_DATA cd;
    cd.dwVersion = WA_CLIENT_DATA_VERSION_1;
    cd.cbClientDataJSON = op->get_cd_len;
    cd.pbClientDataJSON = (PBYTE)op->get_cd;
    cd.pwszHashAlgId = WA_HASH_ALGORITHM_SHA_256;

    /*
     * We don't set WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG, so
     * Windows will treat our salt as a PRF input, and hash it before
     * passing it to the authenticator. (Passing raw hmac-secret salts
     * is reserved to privileged callers.) That makes no difference to
     * us, as long as we do it the same way every time.
     *
     * All the registered credentials go in the allow list, so the
     * user can use whichever of their authenticators is to hand.
     * We pass them in the newer form which carries transport hints
     * (pAllowCredentialList, which overrides CredentialList), because
     * without a hint that a credential lives on a phone, Windows may
     * only offer to use a security key.
     */
    WA_CREDENTIAL_EX allow_ex[WA_MAX_ENTRIES];
    WA_CREDENTIAL_EX *allow_ptrs[WA_MAX_ENTRIES];
    for (DWORD i = 0; i < op->nallow; i++) {
        allow_ex[i].dwVersion = WA_CREDENTIAL_EX_VERSION_1;
        allow_ex[i].cbId = op->allow[i].cbId;
        allow_ex[i].pbId = op->allow[i].pbId;
        allow_ex[i].pwszCredentialType = op->allow[i].pwszCredentialType;
        allow_ex[i].dwTransports = op->allow_transports[i];
        allow_ptrs[i] = &allow_ex[i];
    }
    WA_CREDENTIAL_LIST allow_list;
    allow_list.cCredentials = op->nallow;
    allow_list.ppCredentials = allow_ptrs;
    /* An empty list (when enrolling an existing passkey) means 'any
     * discoverable credential for this RP' */

    WA_GET_ASSERTION_OPTIONS opts;
    memset(&opts, 0, sizeof(opts));
    opts.dwVersion = (variant == WA_PRF_V6 ?
                      WA_GET_ASSERTION_OPTIONS_VERSION_6 :
                      WA_GET_ASSERTION_OPTIONS_VERSION_8);
    if (variant == WA_PRF_V8_RAW)
        opts.dwFlags |= WA_HMAC_SECRET_VALUES_FLAG;
    opts.dwTimeoutMilliseconds = WA_TIMEOUT_MS;
    opts.CredentialList.cCredentials = op->nallow;
    opts.CredentialList.pCredentials = op->nallow ? op->allow : NULL;
    opts.dwAuthenticatorAttachment = WA_AUTHENTICATOR_ATTACHMENT_ANY;
    opts.dwUserVerificationRequirement =
        (op->uv ? WA_USER_VERIFICATION_REQUIREMENT_REQUIRED :
         WA_USER_VERIFICATION_REQUIREMENT_DISCOURAGED);
    opts.pCancellationId = op->have_cancel_id ? &op->cancel_id : NULL;
    opts.pHmacSecretSaltValues = op->probe_without_salt ? NULL : &salt_values;
    opts.pAllowCredentialList = op->nallow ? &allow_list : NULL;

    {
        strbuf *creds = strbuf_new();
        for (DWORD i = 0; i < op->nallow; i++) {
            char tbuf[64];
            char *tag = wa_cred_tag(op->allow[i].pbId, op->allow[i].cbId);
            put_fmt(creds, "%s%s [%s]", i ? ", " : "", tag,
                    wa_transport_names(op->allow_transports[i], tbuf,
                                       sizeof(tbuf)));
            sfree(tag);
        }
        wa_log("GetAssertion: rp \"%s\", options v%lu, uv %s, "
               "%s, allowed credentials: %s",
               op->rp_id_utf8, (unsigned long)opts.dwVersion,
               op->uv ? "required" : "discouraged",
               op->probe_without_salt ? "NO hmac-secret salt (diagnostic)" :
               variant == WA_PRF_V8_RAW ? "raw hmac-secret salt given" :
               variant == WA_PRF_V8_PERCRED ?
               "hmac-secret salt given (PRF input for the credential)" :
               "hmac-secret salt given",
               op->nallow ? creds->s : "any passkey for this RP");
        strbuf_free(creds);
    }
    DWORD t0;
    WA_ASSERTION *as = NULL;
    HRESULT hr;
    for (int attempt = 1;; attempt++) {
        t0 = GetTickCount();
        as = NULL;
        InterlockedExchange(&op->call_tick, (LONG)(t0 | 1));
        hr = p_WebAuthNAuthenticatorGetAssertion(
            op->hwnd, op->rp_id, &cd, &opts, &as);
        InterlockedExchange(&op->call_tick, 0);
        if (!wa_busy_retry(op, "GetAssertion", hr, attempt))
            break;
        if (as)
            p_WebAuthNFreeAssertion(as);
    }
    if (FAILED(hr) || !as) {
        wa_log_failure("GetAssertion", FAILED(hr) ? hr : E_FAIL, t0);
        wa_fail(op, FAILED(hr) ? hr : E_FAIL, "using the credential");
        if (as)
            p_WebAuthNFreeAssertion(as);
        return false;
    }

    if (as->Credential.pbId && as->Credential.cbId > 0 &&
        as->Credential.cbId <= WA_MAX_CRED_ID) {
        memcpy(op->used_cred_id, as->Credential.pbId, as->Credential.cbId);
        op->used_cred_id_len = as->Credential.cbId;
    }
    if (as->dwVersion >= 4)
        op->assert_transport = as->dwUsedTransport;

    {
        char *tag = wa_cred_tag(as->Credential.pbId, as->Credential.cbId);
        wa_log("GetAssertion OK after %lu ms: assertion v%lu, credential "
               "used %s, hmac-secret output: %s (%lu bytes)",
               (unsigned long)(GetTickCount() - t0),
               (unsigned long)as->dwVersion, tag,
               as->dwVersion < WA_ASSERTION_VERSION_3 ? "n/a (old version)" :
               !as->pHmacSecret ? "MISSING" :
               as->pHmacSecret->pbFirst ? "present" : "empty",
               (unsigned long)(as->dwVersion >= WA_ASSERTION_VERSION_3 &&
                               as->pHmacSecret ?
                               as->pHmacSecret->cbFirst : 0));
        sfree(tag);
    }

    if (as->dwVersion >= WA_ASSERTION_VERSION_3 && as->pHmacSecret &&
        as->pHmacSecret->pbFirst &&
        as->pHmacSecret->cbFirst == WA_HMAC_SECRET_LENGTH) {
        memcpy(op->secret, as->pHmacSecret->pbFirst, WA_HMAC_SECRET_LENGTH);
        SecureZeroMemory(as->pHmacSecret->pbFirst, WA_HMAC_SECRET_LENGTH);
        unsigned char any = 0;
        for (size_t i = 0; i < WA_HMAC_SECRET_LENGTH; i++)
            any |= op->secret[i];
        if (!any) {
            /* Something on the way (e.g. a redirection) dropped the
             * real value: never encrypt anything with this. */
            wa_log("GetAssertion: the hmac-secret output is ALL ZEROES");
            op->secret_all_zero = true;
        }
        op->got_secret = true;
    }

    p_WebAuthNFreeAssertion(as);
    return true;
}

/* Before asking for the PRF output another way: false if the user
 * would rather stop. (With no display, the box fails: carry on.) */
static bool wa_ask_next_prf_variant(WebAuthnOp *op, int v, int n)
{
    char *name = FAILED(op->hr) ? wa_error_name(op->hr) : NULL;
    char *msg = dupprintf(
        "Windows Hello did not give Pageant the PRF value when asked that "
        "way (%s).\n\nPageant will now ask for it another way (%d of %d): "
        "confirm with Windows Hello again. If Windows shows an error "
        "first, just close it.",
        FAILED(op->hr) ? (name ? name : "error") : "no value returned",
        v + 1, n);
    sfree(name);
    int r = MessageBoxA(op->hwnd, msg, "Pageant WebAuthn",
                        MB_OKCANCEL | MB_ICONINFORMATION | MB_SETFOREGROUND);
    sfree(msg);
    wa_log("try the PRF request another way (%d of %d)? %s", v + 1, n,
           r == IDCANCEL ? "no, the user stopped" : "yes");
    return r != IDCANCEL && !op->cancelled;
}

/*
 * For a passkey made for later use over Remote Desktop: find a way of
 * asking for the PRF output that this computer's Windows Hello
 * answers, trying them in turn until one works.
 */
static bool wa_thread_try_prf_variants(WebAuthnOp *op)
{
    int n = (wa_api_version >= WA_API_VERSION_8 ? WA_PRF_NVARIANTS : 1);
    for (int v = 0; v < n; v++) {
        if (op->cancelled || (v > 0 && !wa_ask_next_prf_variant(op, v, n)))
            break;
        op->prf_variant = v;
        op->hr = S_OK;
        op->failed_step = NULL;
        op->got_secret = op->secret_all_zero = false;
        bool ok = wa_thread_get_assertion(op);
        bool worked = ok && op->got_secret && !op->secret_all_zero;
        op->prf_tried[v] = true;
        op->prf_worked[v] = worked;
        wa_log("PRF request %d of %d (%s): %s", v + 1, n,
               wa_prf_variant_names[v],
               worked ? "WORKED" : ok ? "no PRF output" : "failed");
        if (worked) {
            if (op->att_secret_given)
                wa_log("its output %s the one given on creation",
                       memcmp(op->att_secret, op->secret,
                              WA_HMAC_SECRET_LENGTH) ? "DIFFERS from" :
                       "is the same as");
            op->prf_good = v;
            return true;
        }
    }
    if (!FAILED(op->hr))
        wa_fail(op, E_FAIL, "getting the PRF value");
    return false;
}

static DWORD WINAPI wa_thread(void *vop)
{
    WebAuthnOp *op = (WebAuthnOp *)vop;

    bool ok = true;
    if (op->kind == WA_OP_ENROLL && op->existing) {
        /*
         * Enrolling a passkey that already exists: let the user pick
         * any of the RP's discoverable credentials, and then treat
         * the one they used as if we had just created it.
         */
        ok = wa_thread_get_assertion(op);
        if (ok && !op->used_cred_id_len) {
            wa_fail(op, E_UNEXPECTED, "using the credential");
            ok = false;
        }
        if (ok) {
            memcpy(op->new_cred_id, op->used_cred_id, op->used_cred_id_len);
            op->new_cred_id_len = op->used_cred_id_len;
            op->transport = op->assert_transport;
            op->created_tick = GetTickCount();
            ptrlen used = make_ptrlen(op->used_cred_id,
                                      op->used_cred_id_len);
            for (size_t i = 0; op->record_data &&
                     i < op->record.nentries; i++)
                if (ptrlen_eq_ptrlen(op->record.entries[i].cred_id, used))
                    op->already_registered = true;
            char tbuf[64];
            char *tag = wa_cred_tag(op->used_cred_id, op->used_cred_id_len);
            wa_log("existing passkey picked: credential %s, transport %s%s",
                   tag, wa_transport_names(op->transport, tbuf,
                                           sizeof(tbuf)),
                   op->already_registered ? " (already registered)" : "");
            sfree(tag);
            /* The repeated request below must use exactly this one */
            op->allow[0].dwVersion = WA_CREDENTIAL_VERSION_1;
            op->allow[0].cbId = op->new_cred_id_len;
            op->allow[0].pbId = op->new_cred_id;
            op->allow[0].pwszCredentialType = WA_CREDENTIAL_TYPE_PUBLIC_KEY;
            op->allow_transports[0] = wa_hint_for_transport(op->transport);
            op->nallow = 1;
        }
    } else if (op->kind != WA_OP_UNLOCK) {
        ok = wa_thread_make_credential(op);
        if (ok) {
            /* Give the new credential time to become usable */
            if (op->cancelled)
                ok = false;
            else if (op->transport & WA_CTAP_TRANSPORT_INTERNAL)
                ok = wa_wait_for_hello(op);
            else
                ok = wa_sleep(op, 500);
            if (!ok)
                wa_fail(op, NTE_USER_CANCELLED, "waiting to use the new "
                        "credential");
        }
    }
    if (ok && op->kind == WA_OP_CREATE) {
        ok = wa_thread_try_prf_variants(op);
    } else if (ok && !(op->kind == WA_OP_ENROLL && op->existing)) {
        if (op->cancelled) {
            wa_fail(op, NTE_USER_CANCELLED, "using the credential");
        } else {
            ok = wa_thread_get_assertion(op);
            int attempt = 1;
            if (!ok && op->kind != WA_OP_UNLOCK &&
                (op->transport & WA_CTAP_TRANSPORT_INTERNAL) &&
                !op->cancelled && wa_hr_is_cancellation(op->hr)) {
                int probe = wa_probe_hello_without_prf(op);
                if (probe > 0)
                    op->hello_no_prf = true;
                else if (probe < 0)
                    attempt = WA_HELLO_RETRIES + 1; /* user gave up */
            }
            while (!ok && op->kind != WA_OP_UNLOCK && !op->hello_no_prf &&
                   (op->transport & WA_CTAP_TRANSPORT_INTERNAL) &&
                   !op->cancelled && wa_hr_is_cancellation(op->hr) &&
                   attempt <= WA_HELLO_RETRIES &&
                   wa_retry_new_hello(op, attempt)) {
                attempt++;
                op->hr = S_OK;
                op->failed_step = NULL;
                ok = wa_thread_get_assertion(op);
            }
            if (ok && attempt > 1)
                wa_log("the new Windows Hello passkey was usable %lu s "
                       "after its creation",
                       (unsigned long)(GetTickCount() - op->created_tick)
                       / 1000);
        }
    }
    if (ok && op->kind == WA_OP_ENROLL && wa_remote_session() &&
        op->got_secret && !op->secret_all_zero && !op->already_registered) {
        /* Check the secret that came over Remote Desktop by asking
         * for it again, before encrypting anything with it */
        unsigned char first[WA_HMAC_SECRET_LENGTH];
        memcpy(first, op->secret, sizeof(first));
        op->got_secret = false;
        wa_log("Remote Desktop: asking again, to check that the secret "
               "is the same");
        if (!wa_sleep(op, WA_REPEAT_DELAY_MS))
            wa_fail(op, NTE_USER_CANCELLED, "using the credential");
        else if (wa_thread_get_assertion(op) && op->got_secret &&
                 memcmp(first, op->secret, sizeof(first)) != 0) {
            wa_log("Remote Desktop: the repeated request returned a "
                   "DIFFERENT secret");
            op->secret_unstable = true;
        } else if (op->got_secret) {
            wa_log("Remote Desktop: the repeated request returned the "
                   "same secret");
        }
        smemclr(first, sizeof(first));
    }

    if (InterlockedCompareExchange(&op->state, WA_STATE_DONE,
                                   WA_STATE_RUNNING) == WA_STATE_RUNNING) {
        SetEvent(op->done_event);
    } else {
        char *name = FAILED(op->hr) ? wa_error_name(op->hr) : NULL;
        wa_log("the WebAuthn request Pageant gave up on has returned "
               "now: %s (0x%08lX)", FAILED(op->hr) ?
               (name ? name : "failed") : "OK", (unsigned long)op->hr);
        sfree(name);
    }
    wa_op_free(op);                    /* the subthread's reference */
    return 0;
}

/*
 * Runs in the main thread while an operation is in progress, and
 * stops waiting for a WebAuthn call that Windows doesn't return from.
 */
static void CALLBACK wa_watchdog(HWND hwnd, UINT msg, UINT_PTR id,
                                 DWORD time)
{
    WebAuthnOp *op = current_op;
    if (!op || op->watchdog != id || op->state != WA_STATE_RUNNING)
        return;
    DWORD call = (DWORD)op->call_tick;
    if (!call)
        return;                        /* not inside a WebAuthn call */
    DWORD now = GetTickCount();

    if (!op->cancelled && now - call >= WA_STUCK_MS) {
        wa_log("Windows has not answered the WebAuthn request in %lu s "
               "(its own time limit is %lu s): cancelling it",
               (unsigned long)(now - call) / 1000,
               (unsigned long)WA_TIMEOUT_MS / 1000);
        op->stuck = true;
        webauthn_cancel();
        return;
    }

    if (op->cancel_tick && now - op->cancel_tick >= WA_ABANDON_MS &&
        now - call >= WA_ABANDON_MS &&
        InterlockedCompareExchange(&op->state, WA_STATE_ABANDONED,
                                   WA_STATE_RUNNING) == WA_STATE_RUNNING) {
        wa_log("Windows has not returned from the WebAuthn request %lu s "
               "after it was cancelled: Pageant stops waiting for it",
               (unsigned long)(now - op->cancel_tick) / 1000);
        SetEvent(op->done_event);
    }
}

static bool wa_op_launch(WebAuthnOp *op)
{
    assert(!current_op);
    op->done_event = CreateEvent(NULL, TRUE, FALSE, NULL);
    if (!op->done_event)
        return false;
    DWORD tid;
    InterlockedIncrement(&op->refs);   /* for the subthread */
    op->thread = CreateThread(NULL, 0, wa_thread, op, 0, &tid);
    if (!op->thread) {
        InterlockedDecrement(&op->refs);
        CloseHandle(op->done_event);
        op->done_event = NULL;
        return false;
    }
    current_op = op;
    op->watchdog = SetTimer(NULL, 0, WA_WATCHDOG_PERIOD_MS, wa_watchdog);
    return true;
}

static char *wa_error_name(HRESULT hr)
{
    if (p_WebAuthNGetErrorName) {
        PCWSTR wname = p_WebAuthNGetErrorName(hr);
        if (wname)
            return wa_dup_narrow(wname);
    }
    return NULL;
}

static bool wa_hr_is_cancellation(HRESULT hr)
{
    if (hr == NTE_USER_CANCELLED || hr == HRESULT_FROM_WIN32(ERROR_CANCELLED))
        return true;
    /* "NotAllowedError" is what the user cancelling the dialog, or
     * letting it time out, looks like from the WebAuthn API. */
    char *name = wa_error_name(hr);
    bool toret = name && !strcmp(name, "NotAllowedError");
    sfree(name);
    return toret;
}

static char *wa_describe_failure(WebAuthnOp *op)
{
    char *name = wa_error_name(op->hr);
    char *msg;
    if (op->kind == WA_OP_ENROLL && name &&
        !strcmp(name, "InvalidStateError")) {
        msg = dupstr("This authenticator is already registered for "
                     "this key.");
    } else if (op->hr == WA_RPC_S_CALL_IN_PROGRESS) {
        msg = dupprintf(
            "Windows is still busy with another WebAuthn request%s. "
            "Finish or cancel it (perhaps a Windows Security window is "
            "still open, or another program is waiting for a passkey), "
            "then try again. (0x%08lX)",
            wa_remote_session() ? " on the computer you're connecting "
            "from" : "", (unsigned long)op->hr);
    } else {
        msg = dupprintf("WebAuthn error while %s: %s (0x%08lX)",
                        op->failed_step,
                        name ? name : win_strerror(op->hr),
                        (unsigned long)op->hr);
    }
    sfree(name);
    return msg;
}

static char *wa_make_label(DWORD transport)
{
    const char *kind = "Authenticator";
    for (size_t i = 0; i < lenof(wa_kinds); i++) {
        if (transport & wa_kinds[i].transport) {
            kind = wa_kinds[i].name;
            break;
        }
    }
    SYSTEMTIME st;
    GetLocalTime(&st);
    return dupprintf("%s, added %04d-%02d-%02d %02d:%02d", kind,
                     st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
}

/* Finish an enrolment: add the new entry to the key's record. */
static bool wa_finish_enroll(WebAuthnOp *op, char **error_out)
{
    ptrlen base_pub = ptrlen_from_strbuf(op->base_pub);
    ptrlen new_cred = make_ptrlen(op->new_cred_id, op->new_cred_id_len);

    /*
     * Re-read the record, in case it has changed since we started.
     * We can add to it if it still uses the salt we gave the
     * authenticator; otherwise we start a new one.
     */
    strbuf *cur_data = wa_load_record(base_pub);
    WaRecord cur;
    bool have_cur = cur_data &&
        wa_parse_record(ptrlen_from_strbuf(cur_data), &cur) &&
        ptrlen_eq_ptrlen(cur.salt, make_ptrlen(op->salt, 32)) &&
        cur.flags == op->flags &&
        ptrlen_eq_string(cur.rp_id, op->rp_id_utf8);

    strbuf *header = NULL;
    ptrlen hdr;
    ptrlen entries[WA_MAX_ENTRIES + 1];
    size_t n = 0;
    if (have_cur) {
        hdr = cur.header;
        for (size_t i = 0; i < cur.nentries; i++)
            if (!ptrlen_eq_ptrlen(cur.entries[i].cred_id, new_cred))
                entries[n++] = cur.entries[i].whole;
    } else {
        header = wa_make_header(ptrlen_from_asciz(op->rp_id_utf8),
                                op->flags, make_ptrlen(op->salt, 32));
        hdr = ptrlen_from_strbuf(header);
    }

    bool ok = false;
    char *label = wa_make_label(op->transport);
    strbuf *entry = NULL, *rec = NULL;
    if (n >= WA_MAX_ENTRIES) {
        *error_out = dupprintf("Too many authenticators registered for "
                               "this key (the limit is %d).",
                               WA_MAX_ENTRIES);
    } else if (!(entry = wa_build_entry(hdr, base_pub, op->secret, new_cred,
                                        label, op->passphrase))) {
        *error_out = dupstr("Unable to generate random numbers");
    } else {
        entries[n++] = ptrlen_from_strbuf(entry);
        rec = wa_assemble_record(hdr, entries, n);
        if (wa_store_record(base_pub, ptrlen_from_strbuf(rec), op->comment))
            ok = true;
        else
            *error_out = dupstr("Unable to save WebAuthn unlock data "
                                "in the registry");
    }

    sfree(label);
    if (entry)
        strbuf_free(entry);
    if (rec)
        strbuf_free(rec);
    if (header)
        strbuf_free(header);
    if (cur_data)
        strbuf_free(cur_data);
    return ok;
}

/* Finish an unlock: decrypt the entry for whichever credential the
 * user chose to use. */
static char *wa_finish_unlock(WebAuthnOp *op)
{
    ptrlen base_pub = ptrlen_from_strbuf(op->base_pub);
    ptrlen used = make_ptrlen(op->used_cred_id, op->used_cred_id_len);
    const WaRecord *r = &op->record;

    /* First try the entry matching the credential the authenticator
     * says it used; then, in case it didn't say, all the others (the
     * MAC check will reject the wrong ones). */
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < r->nentries; i++) {
            bool match = ptrlen_eq_ptrlen(r->entries[i].cred_id, used);
            if (match != (pass == 0))
                continue;
            char *pp = wa_decrypt_entry(r->header, &r->entries[i],
                                        base_pub, op->secret);
            if (pp) {
                wa_set_last_unlock(base_pub, r->entries[i].cred_id);
                return pp;
            }
        }
    }
    return NULL;
}

/*
 * Called in the main thread after the subthread has finished. Does
 * the rest of the work, and returns one of the WA_RESULT_* codes.
 */
static int wa_op_finish(WebAuthnOp *op, char **passphrase_out,
                        char **error_out)
{
    int result;

    *passphrase_out = NULL;
    *error_out = NULL;

    if (op->watchdog) {
        KillTimer(NULL, op->watchdog);
        op->watchdog = 0;
    }
    /* If we've given up on the subthread, it still owns everything it
     * writes, and must not be waited for. */
    bool abandoned = (op->state == WA_STATE_ABANDONED);
    if (!abandoned)
        WaitForSingleObject(op->thread, INFINITE);
    CloseHandle(op->thread);
    op->thread = NULL;
    CloseHandle(op->done_event);
    op->done_event = NULL;
    assert(current_op == op);
    current_op = NULL;

    const char *what = (op->kind == WA_OP_UNLOCK ? "unlock" :
                        op->kind == WA_OP_CREATE ? "passkey creation" :
                        "enrolment");
    if (abandoned) {
        wa_log_windows_events();
        if (!op->stuck) {
            wa_log("%s result: cancelled by Pageant (Windows never "
                   "returned)", what);
            return WA_RESULT_CANCELLED;
        }
        DWORD secs = WA_STUCK_MS / 1000;
        *error_out = dupprintf(
            "Windows did not answer the WebAuthn request for %lu %s, so "
            "Pageant has stopped waiting for it.%s",
            (unsigned long)(secs >= 120 ? secs / 60 : secs),
            secs >= 120 ? "minutes" : "seconds",
            wa_remote_session() ? "\n\nThis is a Remote Desktop session: "
            "the connection may have been interrupted, or a Windows "
            "Security window may still be open on the computer you're "
            "connecting from. Until Windows lets go of that request, new "
            "ones may be refused as busy." : "");
        wa_log("%s result: error: Windows did not answer", what);
        return WA_RESULT_ERROR;
    }
    /* An enrolment whose credential was created, but couldn't then be
     * used: Windows shows its own error and reports a 'cancellation',
     * which we mustn't pass off as the user changing their mind. */
    bool created = (op->kind != WA_OP_UNLOCK && !op->existing &&
                    op->new_cred_id_len > 0);
    if (op->hello_no_prf) {
        char *hint = wa_hello_defect_hint(!wa_remote_session());
        *error_out = dupprintf(
            "Windows Hello%s can use the new passkey, but won't give "
            "Pageant its hmac-secret (PRF) value, which Pageant needs to "
            "protect the passphrase. So it has not been added.\n\n"
            "Windows Hello needs a recent version of Windows 11 for "
            "that.\n\n%s\n\nUntil then, use a phone or a security key%s.",
            wa_remote_session() ? " on the computer you're connecting "
            "from" : "", hint, wa_remote_session() ? " there" : "");
        sfree(hint);
        wa_log("%s result: error: Windows Hello without PRF", what);
        return WA_RESULT_ERROR;
    }
    if (op->kind == WA_OP_CREATE && op->new_cred_id_len > 0 &&
        !op->cancelled) {
        strbuf *sum = strbuf_new();
        int ntried = 0;
        for (int v = 0; v < WA_PRF_NVARIANTS; v++) {
            if (!op->prf_tried[v])
                continue;
            put_fmt(sum, "%s%s: %s", ntried ? "; " : "",
                    wa_prf_variant_names[v],
                    op->prf_worked[v] ? "worked" : "no");
            ntried++;
        }
        wa_log("PRF summary: WebAuthn API %lu; output on creation: %s; "
               "requests: %s", (unsigned long)wa_api_version,
               op->att_secret_given ? "given" : "not given",
               ntried ? sum->s : "none made");
        strbuf_free(sum);
        smemclr(op->att_secret, sizeof(op->att_secret));
        if (op->prf_good >= 0 && !op->secret_all_zero) {
            smemclr(op->secret, sizeof(op->secret));
            wa_log("passkey creation result: OK, and it gives PRF output "
                   "(%s)", wa_prf_variant_names[op->prf_good]);
            if (op->prf_good != WA_PRF_V6)
                op->create_note = dupprintf(
                    "Windows Hello here gives the PRF value only when "
                    "asked in a newer way (%s).",
                    wa_prf_variant_names[op->prf_good]);
            return WA_RESULT_OK;
        }
        char *hint = wa_hello_defect_hint(true);
        *error_out = dupprintf(
            "Windows Hello made the passkey, but did not give Pageant its "
            "PRF (hmac-secret) value, %s.\n\nSo this computer's Windows "
            "Hello can't be used to unlock keys in Pageant yet.\n\n%s"
            "\n\nUntil then, use a phone or a security key instead.",
            ntried > 1 ? "whichever way Pageant asked for it" :
            "which Pageant needs", hint);
        sfree(hint);
        wa_log("passkey creation result: error: no PRF output (%d way(s) "
               "tried)", ntried);
        wa_log_windows_events();
        return WA_RESULT_ERROR;
    }
    if (FAILED(op->hr) && created && !op->cancelled &&
        wa_hr_is_cancellation(op->hr)) {
        char *name = wa_error_name(op->hr);
        *error_out = dupprintf(
            "Windows registered the new authenticator, but then would not "
            "use it (%s). Pageant has to use it once to finish setting it "
            "up, so it has not been added.%s",
            name ? name : "cancelled",
            wa_remote_session() ? "\n\nThis is a Remote Desktop session: "
            "check that the Remote Desktop client redirects WebAuthn "
            "(Windows Hello or security keys), and try again." :
            "\n\nPlease try again.");
        sfree(name);
        wa_log("%s result: error: created, then refused", what);
        wa_log_windows_events();
        return WA_RESULT_ERROR;
    }
    if (FAILED(op->hr)) {
        if (op->cancelled || wa_hr_is_cancellation(op->hr)) {
            wa_log("%s result: cancelled%s (Windows reports most failures "
                   "inside its own dialog this way)", what,
                   op->cancelled ? " by Pageant" : "");
            if (!op->cancelled)
                wa_log_windows_events();
            return WA_RESULT_CANCELLED;
        }
        *error_out = wa_describe_failure(op);
        wa_log("%s result: error: %s", what, *error_out);
        wa_log_windows_events();
        return WA_RESULT_ERROR;
    }

    if (op->secret_all_zero || op->secret_unstable) {
        wa_log("%s result: error: %s secret", what,
               op->secret_all_zero ? "all-zero" : "unstable");
        smemclr(op->secret, sizeof(op->secret));
        *error_out = dupstr(
            op->secret_all_zero ?
            "The authenticator's hmac-secret (PRF) value arrived as all "
            "zeroes, so it can't be used to protect the passphrase." :
            "The authenticator returned a different hmac-secret (PRF) "
            "value when asked again, so it can't be used to protect the "
            "passphrase.");
        return WA_RESULT_ERROR;
    }

    if (!op->got_secret) {
        wa_log("%s result: error: no usable hmac-secret output", what);
        wa_log_windows_events();
        *error_out = dupstr(
            "The WebAuthn authenticator did not return an hmac-secret "
            "(PRF) value. It probably does not support the hmac-secret "
            "extension, or this version of Windows cannot use it with "
            "this kind of authenticator.");
        return WA_RESULT_ERROR;
    }

    if (op->already_registered) {
        *error_out = dupstr("This passkey is already registered for this "
                            "key.");
        wa_log("%s result: error: already registered", what);
        result = WA_RESULT_ERROR;
    } else if (op->kind == WA_OP_CREATE) {
        /* Nothing to store: we only had to see the PRF value work */
        wa_log("passkey creation result: OK, and it gives PRF output");
        result = WA_RESULT_OK;
    } else if (op->kind == WA_OP_UNLOCK) {
        *passphrase_out = wa_finish_unlock(op);
        wa_log("unlock result: %s", *passphrase_out ? "OK" :
               "error: stored data could not be decrypted with the "
               "returned secret");
        if (*passphrase_out) {
            result = WA_RESULT_OK;
        } else {
            *error_out = dupstr(
                "The stored WebAuthn unlock data for this key could not "
                "be decrypted with the secret returned by the "
                "authenticator.");
            result = WA_RESULT_ERROR;
        }
    } else {
        result = wa_finish_enroll(op, error_out) ?
            WA_RESULT_OK : WA_RESULT_ERROR;
        wa_log("enrolment result: %s%s", result == WA_RESULT_OK ? "OK" :
               "error: ", result == WA_RESULT_OK ? "" :
               (*error_out ? *error_out : "?"));
    }

    smemclr(op->secret, sizeof(op->secret));
    return result;
}

static WebAuthnOp *wa_setup_unlock(ptrlen pubblob)
{
    if (!webauthn_available() || current_op)
        return NULL;

    WebAuthnOp *op = wa_op_new(WA_OP_UNLOCK, pubblob);
    if (!op->record_data)
        goto fail;
    wa_log_start("Unlock", op);

    op->rp_id_utf8 = mkstr(op->record.rp_id);
    op->rp_id = wa_dup_wide(op->rp_id_utf8, CP_UTF8);
    op->flags = op->record.flags;
    op->uv = (op->flags & WA_FLAG_UV) != 0;
    memcpy(op->salt, op->record.salt.ptr, sizeof(op->salt));
    for (size_t i = 0; i < op->record.nentries; i++) {
        WA_CREDENTIAL *c = &op->allow[op->nallow];
        c->dwVersion = WA_CREDENTIAL_VERSION_1;
        c->cbId = op->record.entries[i].cred_id.len;
        c->pbId = (PBYTE)op->record.entries[i].cred_id.ptr;
        c->pwszCredentialType = WA_CREDENTIAL_TYPE_PUBLIC_KEY;
        op->allow_transports[op->nallow] =
            wa_hint_for_label(op->record.entries[i].label);
        op->nallow++;
    }
    if (!wa_make_client_data(op->get_cd, &op->get_cd_len, "webauthn.get"))
        goto fail;

    return op;

  fail:
    wa_op_free(op);
    return NULL;
}

static WebAuthnOp *wa_setup_enroll(ptrlen pubblob, const char *comment,
                                   const char *passphrase, bool existing,
                                   char **error)
{
    *error = NULL;
    if (!webauthn_available()) {
        *error = dupstr("WebAuthn is not available on this computer");
        return NULL;
    }
    if (current_op) {
        *error = dupstr("Another WebAuthn operation is already in "
                        "progress");
        return NULL;
    }

    WebAuthnOp *op = wa_op_new(WA_OP_ENROLL, pubblob);
    op->existing = existing;
    wa_log_start(existing ? "Enrolment of an existing passkey" :
                 "Enrolment", op);

    if (op->record_data) {
        /*
         * Adding another authenticator to a key that already has
         * some: keep the same salt and settings, and exclude the
         * existing credentials, so that the same authenticator can't
         * be registered twice.
         */
        if (op->record.nentries >= WA_MAX_ENTRIES) {
            *error = dupprintf("Too many authenticators registered for "
                               "this key (the limit is %d).",
                               WA_MAX_ENTRIES);
            wa_op_free(op);
            return NULL;
        }
        op->rp_id_utf8 = mkstr(op->record.rp_id);
        op->flags = op->record.flags;
        memcpy(op->salt, op->record.salt.ptr, sizeof(op->salt));
        for (size_t i = 0; i < op->record.nentries; i++) {
            WA_CREDENTIAL_EX *c = &op->exclude[i];
            c->dwVersion = WA_CREDENTIAL_EX_VERSION_1;
            c->cbId = op->record.entries[i].cred_id.len;
            c->pbId = (PBYTE)op->record.entries[i].cred_id.ptr;
            c->pwszCredentialType = WA_CREDENTIAL_TYPE_PUBLIC_KEY;
            c->dwTransports = 0;
            op->exclude_ptrs[i] = c;
        }
        op->nexclude = op->record.nentries;
    } else {
        op->rp_id_utf8 = dupstr(WA_RP_ID);
        op->flags = WA_FLAG_UV;
        if (!wa_random(op->salt, sizeof(op->salt))) {
            *error = dupstr("Unable to generate random numbers");
            wa_op_free(op);
            return NULL;
        }
    }
    op->rp_id = wa_dup_wide(op->rp_id_utf8, CP_UTF8);
    op->uv = (op->flags & WA_FLAG_UV) != 0;

    /*
     * Use a hash of the public key as the user handle, so that if the
     * authenticator insists on making a discoverable credential
     * anyway, re-enrolling the same key will overwrite the previous
     * one instead of using up another slot.
     */
    hash_simple(&ssh_sha256, ptrlen_from_strbuf(op->base_pub), op->user_id);

    if (!comment || !*comment)
        comment = "(no comment)";
    op->user_name = wa_dup_wide(comment, CP_ACP);
    char *display = dupprintf("Pageant key: %s", comment);
    op->user_display_name = wa_dup_wide(display, CP_ACP);
    sfree(display);

    op->comment = dupstr(comment);
    op->passphrase = dupstr(passphrase);

    if (!wa_make_client_data(op->create_cd, &op->create_cd_len,
                             "webauthn.create") ||
        !wa_make_client_data(op->get_cd, &op->get_cd_len, "webauthn.get")) {
        *error = dupstr("Unable to generate random numbers");
        wa_op_free(op);
        return NULL;
    }

    return op;
}

/* ----------------------------------------------------------------------
 * Asynchronous API.
 */

static void wa_async_done(void *vop)
{
    WebAuthnOp *op = (WebAuthnOp *)vop;
    char *passphrase, *error;

    delete_handle_wait(op->hw);
    op->hw = NULL;

    int result = wa_op_finish(op, &passphrase, &error);
    if (op->kind == WA_OP_UNLOCK)
        op->unlock_cb(op->cbctx, passphrase, error);
    else
        op->enroll_cb(op->cbctx, result == WA_RESULT_OK, error);

    if (passphrase)
        burnstr(passphrase);
    sfree(error);
    wa_op_free(op);
}

static bool wa_start_async(WebAuthnOp *op)
{
    if (!wa_op_launch(op)) {
        wa_op_free(op);
        return false;
    }
    op->hw = add_handle_wait(op->done_event, wa_async_done, op);
    return true;
}

bool webauthn_unlock_start(ptrlen pubblob, HWND parent,
                           webauthn_unlock_cb_t cb, void *ctx)
{
    WebAuthnOp *op = wa_setup_unlock(pubblob);
    if (!op)
        return false;
    if (parent)
        op->hwnd = parent;
    op->unlock_cb = cb;
    op->cbctx = ctx;
    return wa_start_async(op);
}

bool webauthn_enroll_start(ptrlen pubblob, const char *comment,
                           const char *passphrase,
                           webauthn_enroll_cb_t cb, void *ctx, char **error)
{
    WebAuthnOp *op = wa_setup_enroll(pubblob, comment, passphrase, false,
                                     error);
    if (!op)
        return false;
    op->enroll_cb = cb;
    op->cbctx = ctx;
    if (!wa_start_async(op)) {
        *error = dupstr("Unable to start WebAuthn subthread");
        return false;
    }
    return true;
}

/* ----------------------------------------------------------------------
 * Synchronous API.
 */

static int wa_run_modal(WebAuthnOp *op, char **passphrase, char **error)
{
    if (!wa_op_launch(op)) {
        wa_op_free(op);
        *passphrase = NULL;
        *error = dupstr("Unable to start WebAuthn subthread");
        return WA_RESULT_ERROR;
    }

    /*
     * Wait for the subthread, dispatching window messages in the
     * meantime, as a modal dialog box would.
     */
    bool got_quit = false;
    WPARAM quit_code = 0;
    while (true) {
        DWORD ret = MsgWaitForMultipleObjects(
            1, &op->done_event, FALSE, INFINITE, QS_ALLINPUT);
        if (ret == WAIT_OBJECT_0)
            break;
        if (ret == WAIT_FAILED) {
            WaitForSingleObject(op->done_event, INFINITE);
            break;
        }
        MSG msg;
        while (PeekMessage(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) {
                got_quit = true;
                quit_code = msg.wParam;
                webauthn_cancel();
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessage(&msg);
        }
    }

    int result = wa_op_finish(op, passphrase, error);
    wa_op_free(op);

    if (got_quit)
        PostQuitMessage((int)quit_code);
    return result;
}

char *webauthn_unlock_modal(ptrlen pubblob, char **error)
{
    *error = NULL;
    if (current_op) {
        *error = dupstr("Another WebAuthn operation is already in progress");
        return NULL;
    }
    WebAuthnOp *op = wa_setup_unlock(pubblob);
    if (!op)
        return NULL;

    char *passphrase;
    wa_run_modal(op, &passphrase, error);
    return passphrase;
}

static bool wa_enroll_modal(ptrlen pubblob, const char *comment,
                            const char *passphrase, bool existing,
                            char **error)
{
    WebAuthnOp *op = wa_setup_enroll(pubblob, comment, passphrase, existing,
                                     error);
    if (!op)
        return false;

    char *dummy;
    int result = wa_run_modal(op, &dummy, error);
    assert(!dummy);
    return result == WA_RESULT_OK;
}

bool webauthn_enroll_modal(ptrlen pubblob, const char *comment,
                           const char *passphrase, char **error)
{
    return wa_enroll_modal(pubblob, comment, passphrase, false, error);
}

bool webauthn_enroll_existing_modal(ptrlen pubblob, const char *comment,
                                    const char *passphrase, char **error)
{
    return wa_enroll_modal(pubblob, comment, passphrase, true, error);
}

/*
 * Make a Windows Hello passkey for Pageant's RP on this computer, and
 * check that it gives PRF output. Over Remote Desktop, the client's
 * Windows Hello can't be asked to make a passkey that supports PRF
 * (the redirected request loses the extension), but it will use one
 * that already does. So a user who wants to unlock keys in a remote
 * session with Windows Hello on the computer they connect from runs
 * this on that computer first, and then adds the passkey to the key
 * in the remote Pageant with webauthn_enroll_existing_modal.
 *
 * The user handle depends only on the computer and user names, so
 * doing this again replaces the passkey rather than adding another.
 */
bool webauthn_create_local_passkey(char **error, char **note)
{
    *error = NULL;
    *note = NULL;
    if (!webauthn_available()) {
        *error = dupstr("WebAuthn is not available on this computer");
        return false;
    }
    if (current_op) {
        *error = dupstr("Another WebAuthn operation is already in "
                        "progress");
        return false;
    }

    char computer[MAX_COMPUTERNAME_LENGTH + 1] = "computer";
    DWORD clen = sizeof(computer);
    GetComputerNameA(computer, &clen);
    char user[257] = "user";
    DWORD ulen = sizeof(user);
    GetUserNameA(user, &ulen);

    WebAuthnOp *op = wa_op_new(WA_OP_CREATE, PTRLEN_LITERAL(""));
    op->rp_id_utf8 = dupstr(WA_RP_ID);
    op->rp_id = wa_dup_wide(op->rp_id_utf8, CP_UTF8);
    op->flags = WA_FLAG_UV;
    op->uv = true;

    char *handle = dupprintf("pageant-local-passkey:%s\\%s", computer, user);
    hash_simple(&ssh_sha256, ptrlen_from_asciz(handle), op->user_id);
    sfree(handle);
    char *name = dupprintf("%s@%s", user, computer);
    op->user_name = wa_dup_wide(name, CP_ACP);
    sfree(name);
    char *display = dupprintf("Pageant passkey (%s)", computer);
    op->user_display_name = wa_dup_wide(display, CP_ACP);
    sfree(display);

    if (!wa_random(op->salt, sizeof(op->salt)) ||
        !wa_make_client_data(op->create_cd, &op->create_cd_len,
                             "webauthn.create") ||
        !wa_make_client_data(op->get_cd, &op->get_cd_len, "webauthn.get")) {
        *error = dupstr("Unable to generate random numbers");
        wa_op_free(op);
        return false;
    }
    /* The same salt as a raw hmac-secret salt, as Windows derives it
     * from a PRF input: SHA-256("WebAuthn PRF" || 0x00 || input) */
    {
        ssh_hash *h = ssh_hash_new(&ssh_sha256);
        put_datapl(h, PTRLEN_LITERAL("WebAuthn PRF"));
        put_byte(h, 0);
        put_data(h, op->salt, sizeof(op->salt));
        ssh_hash_final(h, op->raw_salt);
    }
    wa_log("== Creating a passkey on this computer for later use over "
           "Remote Desktop");

    /* wa_run_modal frees the op, so keep a reference for the note */
    InterlockedIncrement(&op->refs);
    char *dummy;
    int result = wa_run_modal(op, &dummy, error);
    assert(!dummy);
    if (result == WA_RESULT_OK && op->create_note)
        *note = dupstr(op->create_note);
    wa_op_free(op);
    return result == WA_RESULT_OK;
}
