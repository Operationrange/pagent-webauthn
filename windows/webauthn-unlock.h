/*
 * Unlocking Pageant key passphrases with a WebAuthn / FIDO2
 * authenticator (a USB/NFC security key, Windows Hello or a phone),
 * via the hmac-secret (PRF) extension of the Windows WebAuthn API.
 *
 * The passphrase of a key is stored in the registry, encrypted
 * under a secret that only the authenticator can recompute. So the
 * key file itself is unchanged, and the passphrase continues to
 * work as a fallback.
 *
 * Several authenticators can be enrolled for the same key; any of
 * them can then be used to unlock it.
 */

#ifndef PUTTY_WINDOWS_WEBAUTHN_UNLOCK_H
#define PUTTY_WINDOWS_WEBAUTHN_UNLOCK_H

/*
 * True if this version of Windows has a WebAuthn API capable of
 * returning hmac-secret / PRF outputs.
 */
bool webauthn_available(void);

/*
 * Query or delete the stored unlock data for a key, identified by
 * its public key blob. (If the blob includes a certificate, the
 * certificate is ignored.) These work even if webauthn_available()
 * returns false.
 */
bool webauthn_key_has_binding(ptrlen pubblob);
size_t webauthn_key_binding_count(ptrlen pubblob); /* no. of authenticators */
bool webauthn_forget_binding(ptrlen pubblob);      /* forget all of them */

/*
 * List the authenticators enrolled for a key, as human-readable
 * labels (free the result with webauthn_free_list), and remove one of
 * them by its index in that list.
 */
char **webauthn_list_authenticators(ptrlen pubblob, size_t *n);
void webauthn_free_list(char **labels, size_t n);
bool webauthn_remove_authenticator(ptrlen pubblob, size_t index);

/*
 * If the passphrase recovered by the most recent successful unlock of
 * this key turned out not to work (because the key file's passphrase
 * has been changed since), call this to delete the stale data for
 * the authenticator that was used.
 */
bool webauthn_discard_last_unlock(ptrlen pubblob);

/*
 * True if a WebAuthn operation is already in progress. (Only one is
 * permitted at a time.)
 */
bool webauthn_busy(void);

/*
 * Ask the current WebAuthn operation, if any, to abort.
 */
void webauthn_cancel(void);

/*
 * Callbacks reporting the results of an asynchronous operation.
 *
 * For unlocking, 'passphrase' is non-NULL on success (and is freed
 * by the caller after the callback returns). On failure it is NULL,
 * and 'error' is a message suitable for showing to the user, or NULL
 * if the user simply cancelled the operation or it timed out.
 *
 * For enrolling, 'success' says whether the unlock data was stored.
 * If not, 'error' is a message, or NULL if the user cancelled.
 * Enrolling adds an authenticator to those already enrolled for the
 * key, if any; the ones already enrolled are excluded, so the user
 * has to use a different one.
 */
typedef void (*webauthn_unlock_cb_t)(void *ctx, const char *passphrase,
                                     const char *error);
typedef void (*webauthn_enroll_cb_t)(void *ctx, bool success,
                                     const char *error);

/*
 * Start an asynchronous operation. The WebAuthn API is called in a
 * subthread, and the callback is called later from the main event
 * loop (via a handle-wait), unless the start function returns false,
 * in which case the callback is never called.
 *
 * 'parent' is the window the Windows WebAuthn dialog should be shown
 * over (NULL means the current foreground window).
 *
 * webauthn_unlock_start returns false if WebAuthn is unavailable or
 * busy, or there is no stored data for the key. webauthn_enroll_start
 * returns false with *error set to a message.
 */
bool webauthn_unlock_start(ptrlen pubblob, HWND parent,
                           webauthn_unlock_cb_t cb, void *ctx);
bool webauthn_enroll_start(ptrlen pubblob, const char *comment,
                           const char *passphrase,
                           webauthn_enroll_cb_t cb, void *ctx, char **error);

/*
 * Synchronous versions, for use in already-modal code paths. They
 * still run the WebAuthn API in a subthread, and pump window
 * messages while they wait.
 *
 * webauthn_unlock_modal returns a dynamically allocated passphrase
 * (to be freed with burnstr) or NULL. In the latter case, *error is
 * set to an error message or to NULL (cancelled / timed out).
 *
 * webauthn_enroll_modal returns true on success. On failure, *error
 * is set to an error message or NULL (cancelled / timed out).
 */
char *webauthn_unlock_modal(ptrlen pubblob, char **error);
bool webauthn_enroll_modal(ptrlen pubblob, const char *comment,
                           const char *passphrase, char **error);

/*
 * Like webauthn_enroll_modal, but instead of creating a credential,
 * let the user pick one of the passkeys for Pageant that already
 * exist (as made by webauthn_create_local_passkey).
 */
bool webauthn_enroll_existing_modal(ptrlen pubblob, const char *comment,
                                    const char *passphrase, char **error);

/*
 * Make a Windows Hello passkey for Pageant on this computer, and check
 * that it gives an hmac-secret (PRF) value. For Windows Hello over
 * Remote Desktop: the passkey has to be made locally on the computer
 * the user connects from, and then added to keys in the remote Pageant
 * with webauthn_enroll_existing_modal.
 */
bool webauthn_create_local_passkey(char **error, char **note);

/*
 * Diagnostic log of WebAuthn operations (never containing secrets).
 * webauthn_log_path returns the file it's written to (or NULL), and
 * webauthn_log lets the rest of Pageant add to it.
 */
const char *webauthn_log_path(void);

/*
 * Are we in a Remote Desktop session (where WebAuthn requests go to
 * the client computer, if it allows)?
 */
bool webauthn_remote_session(void);
PRINTF_LIKE(1, 2) void webauthn_log(const char *fmt, ...);

#endif /* PUTTY_WINDOWS_WEBAUTHN_UNLOCK_H */
