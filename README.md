# Passwordless Login for Silverstripe

Passwordless **primary** login for Silverstripe CMS: members sign in with a
single-use one-time code sent to their e-mail (or, via a pluggable channel, SMS),
and optionally with a **passkey**. No passwords.

> Not to be confused with `xddesigners/otp-authenticator`, which adds an OTP as a
> **second factor** on top of a password via `silverstripe/mfa`. This module
> **replaces** the password as the primary method.

## How it works

The member enters their e-mail and picks a method (both configurable):

- **Code** — a short numeric code is delivered; the member types it in. Bound to
  the requesting browser session.
- **Link** — a one-time login link is delivered; clicking it lands on a
  **confirm page** (a POST), which defeats e-mail link prefetchers/scanners that
  would otherwise trip an auto-login. The URL uses a selector/verifier token
  (high entropy, never stored in plaintext). The landing page moves on by itself
  instead of redirecting, so the link also works from webmail with Silverstripe's
  default `SameSite=Strict` session cookie.

Either way, if the e-mail resolves to an allowed member, the account is logged in.

### Only passwordless on the front end

By default the passwordless login sits next to Silverstripe's password login, so the login page shows both
forms, one below the other. To show only the passwordless form on the front end and only the password form
for the CMS, bind `Security` to `ScopedSecurity`:

```yml
SilverStripe\Core\Injector\Injector:
  SilverStripe\Security\Security:
    class: XD\PasswordlessLogin\Security\ScopedSecurity
```

It decides by where the login leads (its `BackURL`): on the way to `/admin` it shows the password form,
anywhere else the passwordless one. If that would leave no form, it shows them all. The CMS re-login
(`CMSSecurity`) is a separate controller and always asks for the password. To offer only the code (no
choice between code and link), also set `OtpService.enable_link: false`.

### Code boxes

```yml
XD\PasswordlessLogin\Authenticator\PasswordlessLoginHandler:
  code_boxes: true
```

Shows the login code as separate boxes, one per digit. The whole code can be pasted into any box at
once, the phone's "code from e-mail" autofill fills them all, and typing moves on to the next box by
itself (backspace and the arrow keys go back). The normal code field stays in the form, hidden, so
without JavaScript the page works as before. Off by default, because a site that already adds its own
boxes (through `updateVerifyForm` or its own script) would otherwise show two sets.

## Extension points

Two Injector-bound seams let a project adapt the module without touching its core:

- **`OtpMemberResolver`** — maps an e-mail to the `Member` to log in (deny with
  `null`). Default: match an existing `Member` by e-mail. Override to add rules
  and/or just-in-time account creation.

  ```php
  class MyResolver implements XD\PasswordlessLogin\Contract\OtpMemberResolver
  {
      public function memberForEmail(string $email): ?SilverStripe\Security\Member { /* … */ }
  }
  ```

- **`OtpDeliveryChannel`** — how the code reaches the member. Default:
  `EmailDelivery`. Implement this and repoint the binding to add SMS.

```yaml
SilverStripe\Core\Injector\Injector:
  XD\PasswordlessLogin\Contract\OtpMemberResolver:
    class: App\MyResolver
```

### Starting the code step from your own form

After a registration form has created the account, send the visitor straight to
the code step instead of logging them in unverified. This confirms the e-mail
address with the same rules as the login form (resolver, rate limits, session
binding):

```php
use XD\PasswordlessLogin\Authenticator\PasswordlessLoginHandler;

$url = PasswordlessLoginHandler::startCodeLogin(
    $this->getRequest(),
    $member->Email,
    $backURL,                                   // optional local return URL
    'Your account is ready. Enter the code we e-mailed you.' // optional notice
);
return $this->redirect($url);
```

## Passkeys

Optional, off by default. With passkeys on, a member signs in with the device
unlock (fingerprint, face, PIN or device password), their phone, a password
manager or a security key, instead of waiting for an e-mail. The e-mail code or
link stays: it is how a member gets their first passkey on a device, and the way
back in when a device is lost.

### How it works for members

1. **The first sign-in on a device is always with the e-mail code (or link).** A
   passkey is linked to an account, so the site first needs proof that the visitor
   owns that e-mail address. Otherwise anyone could put their own passkey on
   someone else's account.
2. **Straight after that sign-in the site offers a passkey**: "Sign in faster next
   time", with a "Create a passkey" button. One click and the device unlock, and
   the passkey exists. "Not now" skips it.
3. **From then on**: click the e-mail field (the browser lists the passkeys it has
   for the site) or "Sign in with a passkey", confirm with the device unlock, and
   the member is signed in. No e-mail address to type, no code to wait for.

A fingerprint reader is not needed. Without one, the device PIN or password
counts (Windows Hello PIN, the Mac's password), or the member uses:

- **their phone**: the browser shows a QR code; scan it with the phone that holds
  the passkey (Bluetooth on both devices);
- **a password manager** (Google Password Manager, iCloud Keychain, 1Password,
  Bitwarden and others), which also syncs the passkey to their other devices;
- **a security key** (e.g. a YubiKey).

A lost or replaced device is no problem: the member signs in with the e-mail code
and removes the old device's passkey (or an admin does, in the CMS).

### Turning it on for a site

1. **HTTPS.** Browsers only allow passkeys on `https://` and on `localhost`. On
   plain `http://` the module hides the passkey parts and never shows the offer.
2. **Decide the domain before anyone creates a passkey.** A passkey belongs to a
   domain, the *relying party ID* (`rp_id`). The default is the site's host
   (`www.example.com`). To share passkeys between subdomains (`www.example.com`,
   `shop.example.com`), set it to the registrable domain:

   ```yaml
   XD\PasswordlessLogin\Service\PasskeyService:
     rp_id: 'example.com'
   ```

   Changing `rp_id` later makes every existing passkey unusable: members then sign
   in with the e-mail code and create a new one.
3. **Enable** and run `dev/build` (it adds the table `PasswordlessLogin_Passkey`):

   ```yaml
   XD\PasswordlessLogin\Service\PasskeyService:
     enabled: true
   ```

4. **Link to the passkeys page** from the member's account menu or account page,
   see [Linking to the passkeys page](#linking-to-the-passkeys-page).
5. Optional: show only the passwordless form on the front end (`ScopedSecurity`,
   see above) and the code as one box per digit (`code_boxes`).
6. **Try it** on the HTTPS site, or locally on `localhost` (see
   [Trying it locally](#trying-it-locally)).

### Pages

| Where | URL | What |
|---|---|---|
| Login page | `<login url>` (e.g. `/Security/login`) | The e-mail field offers the browser's passkeys (autofill), plus a "Sign in with a passkey" link. Neither asks for the e-mail address, so nothing reveals whether an account exists. |
| Offer after an e-mail login | `<login url>/passwordless/passkey/setup` | "Sign in faster next time": create a passkey on this device, or "Not now". |
| The member's passkeys | `<login url>/passwordless/passkey` | Lists the member's passkeys (provider or device, when added, last used, whether it syncs), adds a new one, removes one. |
| CMS | Security, a member, **Passkeys** tab | The member's passkeys; an admin can delete one. On your own profile there is also an "Add a passkey on this device" link to the passkeys page. |

`passwordless` in these URLs is the name the authenticator is registered under
(`Security.authenticators`); it follows that name when a project changes it.

### Linking to the passkeys page

Members only find the passkeys page through a link. Every template has
`$PasskeysLink`: the URL of the signed-in member's passkeys page, or empty when
passkeys are off, nobody is signed in, or this member may not sign in with a
passkey (see [Who may use passkeys](#who-may-use-passkeys)). So the account menu
needs one line:

```html
<% if $PasskeysLink %><a href="$PasskeysLink">Passkeys</a><% end_if %>
```

In PHP: `XD\PasswordlessLogin\View\PasskeyTemplateGlobals::passkeysLink()` (same
rules), or `PasswordlessLoginHandler::passkeysLink()` for the bare URL.

The page works for every signed-in member, also for a CMS user who signed in with
a password through `/admin` while `ScopedSecurity` is on.

### When the offer appears

After a sign-in with the e-mail code or link, the member is sent to the offer
page when all of these hold:

- passkeys are enabled and `offer_after_login` is on (the default);
- the site runs on HTTPS or `localhost`;
- the member is allowed to sign in (the resolver) and has fewer than
  `max_passkeys_per_member` passkeys;
- this browser has not said "Not now" in the last `offer_snooze_days` days;
- this browser did not already create a passkey that still exists for this member.

It is not shown after a sign-in *with* a passkey, nor when the member confirmed a
code on the passkeys page itself. When the browser cannot make a passkey (no device
unlock, no phone option), the page skips itself and the offer stays away for
`offer_snooze_days` in that browser.

The choice is kept per browser in the cookie `pwl_passkey_offer` (HttpOnly):
`later` after "Not now", or `passkey-<hash>` after a passkey was created there, so
the offer comes back as soon as that passkey is removed. Delete the cookie to see
the offer again straight away.

### Adding and removing passkeys

- **Adding** on the passkeys page needs a sign-in in the last
  `register_max_age_seconds` (15 minutes). After that the page first e-mails a
  code ("E-mail me a code"), then the member can add one. A passkey is always made
  in the browser the member is using; nobody can add one for someone else.
- A device that already has a passkey for the account is refused by the browser
  (the page says so).
- **Removing**: the member on the passkeys page, or an admin on the member's
  Passkeys tab in the CMS. Deleting a member deletes their passkeys.
- **The browser follows** (WebAuthn Signal API). A passkey removed on the passkeys
  page disappears from that browser right away. One removed elsewhere (another
  device, or the CMS) is dropped the first time the browser tries it, so it is not
  offered again. The site also tells the browser which passkeys still count after
  each passkey sign-in. Browsers without the Signal API (it is in Chrome and Safari)
  keep offering a removed passkey; signing in with it then fails with a message, and
  the e-mail code still works.

### Who may use passkeys

The project's `OtpMemberResolver` still decides who may sign in, also with a
passkey. A member who is no longer allowed in (left the group, account locked)
keeps their passkeys, but cannot sign in with them, gets no offer and no
`$PasskeysLink`. A resolver that excludes CMS admins (so they keep using their
password) therefore also keeps passkeys away from them.

### Passkey security

Passkeys are checked with [`web-auth/webauthn-lib`](https://github.com/web-auth/webauthn-framework):

- **A passkey is a complete sign-in.** Only discoverable credentials ("passkeys")
  are created, and the device unlock (user verification) is required on every use,
  so it is something the member has (the device) plus something they are or know.
- **Every ceremony has its own challenge**: 32 random bytes, kept in the session,
  used at most once and valid for `timeout_seconds`.
- **Origin and domain are checked** (`allowed_origins`, `rp_id`): a passkey made
  for this site does not work on a look-alike site, which makes passkeys resistant
  to phishing.
- **The signature counter is checked**, against cloned authenticators that report
  one.
- **Only public keys are stored.** The credential ID is stored hashed (for the
  lookup) next to the public key record. Attestation is "none": no device data is
  collected; the provider's AAGUID only gives the passkey a readable name.
- **No personal data in the passkey**: the account ID inside it (the user handle)
  is 32 random bytes; the e-mail address is only the label the browser shows.
- **Nothing reveals which accounts exist**: the passkey sign-in asks for no e-mail
  address and gives one neutral error. The only extra signal, "this site does not
  know this passkey" (for the Signal API), concerns a passkey the visitor's own
  browser holds.
- **Adding a passkey needs a recent sign-in** (see above), so a session left open
  on a shared computer is not enough to add one.
- The JSON endpoints only take POST with the CSRF token; signing in goes through
  Silverstripe's normal login (new session ID).

### Browser support

Current Chrome, Edge, Safari and Firefox support passkeys, on desktop and mobile.
The autofill in the e-mail field needs a browser with "conditional mediation"
(all of these); otherwise the "Sign in with a passkey" link does the same. The
script checks what the browser can do and hides what it cannot. Without
JavaScript the page is the plain e-mail login.

### Data

Table `PasswordlessLogin_Passkey`, one row per passkey: `MemberID`, `Name`
(provider or "browser on system"), `CredentialIDHash` (unique), `UserHandle`,
`Record` (the public key record as JSON, including the counter), `AAGUID`,
`BackedUp` (whether it syncs), `LastUsedAt`, `Created`.

### Customising

- **Templates**, to override in the theme: `XD/PasswordlessLogin/PasskeyLogin`
  (login page), `PasskeyRegister` (the create button and "Not now"),
  `PasskeySetup` (offer page), `Passkeys` (passkeys page).
- **Strings**: all texts (e-mail login and passkeys) come in English, Dutch, German,
  French, Spanish and Italian (`lang/en|nl|de|fr|es|it.yml`; German, French and
  Spanish address the visitor formally). Override any of them in the project's
  own `lang/` files.
- **Styles**: `client/css/passwordless-login.css` holds the basic layout, plus the
  look on Silverstripe's standard login page (`silverstripe/login-forms`): green
  button left, plain link right, one panel width. A site with its own login
  template only gets the layout. Drop the file with
  `Requirements::block(PasswordlessLoginHandler::CSS)`.
- **Script**: `client/js/passkeys.js`, no dependencies.
- **Passkey names**: `aaguid_names` maps provider IDs to names; unknown providers
  (and Apple's, which sends none) are named after the browser and system.

### Configuration

`XD\PasswordlessLogin\Service\PasskeyService`:

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Turn passkeys on. |
| `rp_id` | site host | The domain passkeys belong to; set the registrable domain to share them across subdomains. Decide before members create any. |
| `rp_name` | SiteConfig title, else host | Name shown in the browser's passkey dialog. |
| `allowed_origins` | the site's own origin | Origins (`https://host[:port]`) allowed to use the passkeys. |
| `allow_subdomains` | `false` | Also accept subdomains of `allowed_origins`. |
| `user_verification` | `required` | `required`: every use needs the device unlock. `preferred` lets authenticators without one through (weaker). |
| `timeout_seconds` | `300` | How long the browser waits, and how long a challenge stays valid. |
| `offer_after_login` | `true` | Offer a passkey after an e-mail sign-in. |
| `offer_snooze_days` | `30` | How long "Not now" hides the offer in a browser. |
| `register_max_age_seconds` | `900` | Adding a passkey needs a sign-in at most this long ago. |
| `max_passkeys_per_member` | `20` | Upper limit per member. |
| `aaguid_names` | known providers | Display names per provider ID. |

### Trying it locally

Passkeys do not work on a local `http://*.test` site: the browser refuses them
there. Serve the site on `localhost` instead, for example with PHP's built-in
server (with a small router that sends everything except existing files to
`public/index.php`) and, when the site runs in a VM, an SSH tunnel:

```bash
ssh -t -L 8062:127.0.0.1:8062 user@vm 'php -S 127.0.0.1:8062 -t /path/to/site/public /path/to/router.php'
```

Then open `http://localhost:8062/Security/login`. Send the site's mail to a mail
catcher (e.g. Mailpit, `MAILER_DSN="smtp://127.0.0.1:1025"`) to read the codes,
and set `Email.admin_email`: without it Silverstripe sends from
`no-reply@<host>`, which is not a valid address on `localhost:8062`.

### Troubleshooting

- **No offer after signing in with a code**: the site runs on plain `http://`
  (not localhost); this browser said "Not now" (delete the `pwl_passkey_offer`
  cookie); this browser already made a passkey that still exists; the browser
  cannot make passkeys; or `offer_after_login` is off.
- **The browser only shows a QR code or "security key"**: this device has no
  passkey for the site yet. Sign in with the e-mail code first and create one.
- **"Signing in with this passkey did not work"**: the passkey was removed on the
  site (or in the CMS). Chrome and Safari then stop offering it; sign in with the
  code and create a new one.
- **All passkeys stopped working after a domain change**: `rp_id` changed (or the
  site moved to another domain). Members sign in with the code and create new ones.
- **The phone does not react to the QR code**: Bluetooth must be on, on both
  devices. Phones may also refuse passkeys for `localhost`; try that on the HTTPS
  site.

## Security

Designed against the OWASP Authentication guidance and NIST SP 800-63B:

- **Codes** are generated with a CSPRNG (`random_int`), **stored only as `password_hash()`**
  and checked in constant time.
- **Single use**: a new request replaces that browser's previous code (not a code
  another browser asked for, so nobody can kill the code a member is about to type);
  a code or link signs in at most once, also when the same one is submitted in
  parallel (one atomic update).
- **Short lifetime** (10 minutes) and **at most 5 tries per code**, counted in the
  database before each check, so parallel guesses cannot get past the limit.
- **Guessing budget per address**: after `max_failed_attempts` (20) wrong codes in a
  row within `failed_attempts_window_seconds` (an hour; a successful code login resets
  it), code login pauses for that address. That caps guessing at 20 tries an hour,
  however many IP addresses or browsers an attacker uses, and every try costs them an
  e-mail to the member, which shows. Links and passkeys keep working meanwhile. A longer
  window is stricter against guessing but lets an attacker pause someone's code login
  for longer; for high-value accounts also consider `code_length: 8`.
- **Rate limiting**: a cooldown per address (`request_cooldown_seconds`, 30 s), a cap
  per address (`email_max_requests`, 6 codes and links per `email_window_seconds`, an
  hour) and a cap per IP address (`ip_max_requests`, 10 an hour; IPv6 counted per /64
  network, so one connection cannot use a fresh address for every request). The cap
  per address bounds the mail one member can get, however many IP addresses send the
  requests. A request over a limit gets the same response as any other and sends
  nothing; an earlier code stays valid.
- **No account enumeration**: the same responses whether an address exists or not,
  and every path costs the same hash work, both when asking for a code and when
  entering one. Under PHP-FPM the e-mail is sent after the response has gone out
  (`deliver_after_response`), so its sending time does not give it away either. The
  session is stored before that, so the next page always finds it.
- **Session binding** (default on): a code only works in the browser session that
  asked for it; an intercepted code is useless elsewhere.
- **Login links** use a selector/verifier token (only the verifier's hash is stored)
  and a confirm step (a POST) against e-mail link scanners. The confirm page names
  the account, so someone tricked into opening another person's link sees whose
  account it is. **Links are never built from the request's Host header**: only from
  `link_base_url`, `Director.alternate_base_url`, `SS_BASE_URL`, or the request host
  when `SS_ALLOWED_HOSTS` guards it. Without one of these the link option is off,
  because an attacker could otherwise get a link pointing to their own domain e-mailed
  to a member.
- **Checked again at the moment of login**: the resolver must still return the member
  and Silverstripe must allow the login (`validateCanLogin()`: not locked out, no
  extension against it), for codes, links and passkeys alike.
- **CMS users keep their password** with the default resolver: members with any CMS
  access cannot sign in with only a code, link or passkey (set
  `ExistingMemberResolver.allow_cms_users: true` to allow it). Passwordless login
  replaces the password and any second factor (`silverstripe/mfa`), so whoever reads
  the mailbox gets in.
- The plaintext code never appears in URLs, storage or logs. Audit events are logged
  without secrets.
- **No open redirect**: after login only to a page of this site; addresses with
  control characters, spaces or backslashes are refused (browsers would read
  `/<tab>/evil.com` as `//evil.com`).
- Forms carry CSRF protection; the session ID changes on login (anti-fixation).
- **Passkeys**: see [Passkey security](#passkey-security) above.

### Hosting checklist

- **Serve over HTTPS** with secure cookies (Silverstripe 6 defaults to this).
- **Set `SS_ALLOWED_HOSTS`** (and `SS_BASE_URL`). It protects every absolute URL the
  site builds against Host header injection, and the login link needs one of them.
- **Behind a proxy, load balancer or CDN, set `SS_TRUSTED_PROXY_IPS`.** Otherwise every
  visitor appears to come from the proxy's IP address, and the per-IP cap (10 requests
  an hour) stops code requests for everyone.
- **Schedule `OtpService::purgeStale()`** (see Housekeeping): the token table holds
  e-mail addresses and IP addresses.
- **Restrict access to the web server's access logs**: they contain login-link tokens,
  which stay valid until used or for 15 minutes.
- **A custom resolver decides about CMS users itself.** If it returns them, they sign in
  without their password and second factor.
- **`ScopedSecurity` only chooses which form is shown**; it is not an access control.
  The passwordless pages stay reachable by URL, so keep people out through the resolver.

Configurable via `XD\PasswordlessLogin\Service\OtpService`: `code_length`,
`ttl_seconds`, `link_ttl_seconds`, `max_attempts`, `max_failed_attempts`,
`failed_attempts_window_seconds`, `request_cooldown_seconds`, `email_max_requests`,
`email_window_seconds`, `ip_max_requests`, `ip_window_seconds`, `bind_to_session`, `link_base_url`, `deliver_after_response`.

## Housekeeping

`OtpService::purgeStale()` deletes consumed/expired codes — call it from a
scheduled task. Codes younger than the per-address windows (an hour by default) stay,
because the cap per address and the guessing pause count them.

## Licence

BSD-3-Clause.
