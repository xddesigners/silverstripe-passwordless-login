<?php

namespace XD\PasswordlessLogin\Service;

use Psr\Log\LoggerInterface;
use SilverStripe\Control\Controller;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\Middleware\AllowedHostsMiddleware;
use SilverStripe\Core\Cache\CacheFactory;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\ORM\DataObject;
use SilverStripe\ORM\DB;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use Throwable;
use XD\PasswordlessLogin\Contract\OtpDeliveryChannel;
use XD\PasswordlessLogin\Contract\OtpMemberResolver;
use XD\PasswordlessLogin\Model\LoginToken;
use XD\PasswordlessLogin\Support\LoginMessage;

/**
 * Issues and verifies single-use passwordless login secrets: short numeric CODES
 * (member types them) and login LINKS (member clicks; verified on a confirm page).
 *
 * Security properties (both methods):
 *  - CSPRNG secrets; stored only as password_hash(); constant-time verification.
 *  - One active code per e-mail and browser session (a new request replaces that
 *    browser's earlier code, not another browser's); one active link per e-mail.
 *  - Short TTL, per-e-mail cooldown and hourly cap, per-IP rate limiting.
 *  - Enumeration-hardened: request*() returns nothing and burns a bcrypt on the
 *    deny path, so an unknown address is not distinguishable by result or timing
 *    (e-mail send latency is the residual signal; rate limiting bounds it).
 *  - The plaintext secret never touches storage, and (for links) never the DB —
 *    the URL uses a selector/verifier split.
 *
 * Codes additionally bind to the requesting browser session and cap attempts, per
 * code (max_attempts, counted atomically) and per address over time
 * (max_failed_attempts): wrong codes in a row pause code login for that address.
 * Links use a high-entropy verifier (brute-force infeasible) and are meant to be
 * confirmed via a POST on a landing page (defeats e-mail link prefetching) — the
 * controller consumes the token there. Links are only built from a trusted base
 * URL, never from the request's Host header.
 */
class OtpService
{
    use Injectable;
    use Configurable;

    private static bool $enable_code = true;
    private static bool $enable_link = true;
    private static int $code_length = 6;
    private static int $ttl_seconds = 600;
    private static int $link_ttl_seconds = 900;
    private static int $max_attempts = 5;
    private static int $request_cooldown_seconds = 30;
    private static int $ip_max_requests = 10;
    private static int $ip_window_seconds = 3600;
    private static bool $bind_to_session = true;
    private static string $link_path = 'passwordless-login/link';

    /**
     * Wrong codes in a row (since the last successful code login, within the window) after which code
     * login pauses for that address: no new codes, none accepted. 0 = off. Bounds slow guessing spread
     * over many codes and IP addresses; links and passkeys keep working.
     */
    private static int $max_failed_attempts = 20;
    private static int $failed_attempts_window_seconds = 3600;

    /**
     * Codes and links sent to one address within the window, after which requests for it are ignored until
     * the window moves on. 0 = off. Bounds the mail to one address from many IP addresses, which the
     * per-IP limit alone does not.
     */
    private static int $email_max_requests = 6;
    private static int $email_window_seconds = 3600;

    /**
     * Base URL for login links, e.g. 'https://www.example.com'. Null = Director.alternate_base_url, else
     * SS_BASE_URL, else the request's host only when SS_ALLOWED_HOSTS protects it. Without any of these
     * the link method is off: a link built from an attacker's Host header would send the token to them.
     */
    private static ?string $link_base_url = null;

    /**
     * Send the e-mail after the response has gone out (PHP-FPM), so the time it takes to send does not
     * reveal whether an address exists. Falls back to sending straight away elsewhere.
     */
    private static bool $deliver_after_response = true;

    private const SESSION_KEY = 'PasswordlessLogin.SessionToken';

    public function isMethodEnabled(string $method): bool
    {
        if ($method === LoginMessage::TYPE_CODE) {
            return (bool) $this->config()->get('enable_code');
        }
        if ($method === LoginMessage::TYPE_LINK) {
            return (bool) $this->config()->get('enable_link') && $this->linkBaseURL() !== null;
        }
        return false;
    }

    /**
     * The trusted base URL login links are built from, or null when there is none (see $link_base_url).
     */
    public function linkBaseURL(): ?string
    {
        foreach ([
            (string) $this->config()->get('link_base_url'),
            (string) Injector::inst()->convertServiceProperty(Director::config()->get('alternate_base_url')),
            (string) Environment::getEnv('SS_BASE_URL'),
        ] as $base) {
            if (preg_match('#^https?://[^/?\#]+#i', $base)) {
                return $base;
            }
        }
        $allowed = (array) Injector::inst()->get(AllowedHostsMiddleware::class)->getAllowedHosts();
        if ($allowed && !in_array('*', $allowed, true)) {
            // The middleware has already rejected requests for any other host.
            return Director::absoluteBaseURL();
        }
        return null;
    }

    /** The enabled methods, in display order. */
    public function enabledMethods(): array
    {
        $methods = [];
        if ($this->isMethodEnabled(LoginMessage::TYPE_CODE)) {
            $methods[] = LoginMessage::TYPE_CODE;
        }
        if ($this->isMethodEnabled(LoginMessage::TYPE_LINK)) {
            $methods[] = LoginMessage::TYPE_LINK;
        }
        return $methods;
    }

    /**
     * Request a numeric CODE. Always safe to call; reveals nothing about whether
     * the address exists.
     */
    public function requestCode(string $email, HTTPRequest $request): void
    {
        if (!$this->isMethodEnabled(LoginMessage::TYPE_CODE)) {
            return;
        }
        [$member, $memberEmail] = $this->beginRequest($email, $request, LoginToken::TYPE_CODE);
        if (!$member) {
            return;
        }

        if ($this->config()->get('bind_to_session')) {
            // Replace only this browser's earlier code. A request from another browser (e.g. someone else
            // typing this address) must not kill a code the member is about to enter.
            $previous = (string) $request->getSession()->get(self::SESSION_KEY);
            foreach (LoginToken::get()->filter([
                'Email' => $memberEmail,
                'Type' => LoginToken::TYPE_CODE,
                'ConsumedAt' => null,
                'SessionToken' => $previous !== '' ? $previous : '-',
            ]) as $old) {
                $this->consume($old);
            }
        } else {
            $this->invalidateActiveFor($memberEmail, LoginToken::TYPE_CODE);
        }

        $code = $this->generateCode();
        $sessionToken = bin2hex(random_bytes(32));

        $token = LoginToken::create();
        $token->Type = LoginToken::TYPE_CODE;
        $token->Email = $memberEmail;
        $token->MemberID = $member->ID;
        $token->SecretHash = password_hash($code, PASSWORD_DEFAULT);
        $token->ExpiresAt = $this->expiryFrom((int) $this->config()->get('ttl_seconds'));
        $token->Attempts = 0;
        $token->IP = $this->ip($request);
        $token->SessionToken = $this->config()->get('bind_to_session') ? $sessionToken : null;
        $token->write();

        if ($this->config()->get('bind_to_session')) {
            $request->getSession()->set(self::SESSION_KEY, $sessionToken);
        }

        $ttlMinutes = (int) ceil(((int) $this->config()->get('ttl_seconds')) / 60);
        $this->deliver($member, LoginMessage::code($code, $ttlMinutes), $request);
    }

    /**
     * Request a login LINK. The URL carries a selector.verifier token; only the
     * verifier's hash is stored. Not session-bound (links open cross-device).
     */
    public function requestLink(string $email, HTTPRequest $request): void
    {
        if (!$this->isMethodEnabled(LoginMessage::TYPE_LINK)) {
            return;
        }
        [$member, $memberEmail] = $this->beginRequest($email, $request, LoginToken::TYPE_LINK);
        if (!$member) {
            return;
        }
        $base = $this->linkBaseURL();
        if ($base === null) {
            $this->logger()?->error('passwordless: no trusted base URL for login links; set SS_BASE_URL or SS_ALLOWED_HOSTS');
            return;
        }

        $this->invalidateActiveFor($memberEmail, LoginToken::TYPE_LINK);

        $selector = bin2hex(random_bytes(9));
        $verifier = bin2hex(random_bytes(32));

        $token = LoginToken::create();
        $token->Type = LoginToken::TYPE_LINK;
        $token->Email = $memberEmail;
        $token->MemberID = $member->ID;
        $token->Selector = $selector;
        $token->SecretHash = password_hash($verifier, PASSWORD_DEFAULT);
        $token->ExpiresAt = $this->expiryFrom((int) $this->config()->get('link_ttl_seconds'));
        $token->Attempts = 0;
        $token->IP = $this->ip($request);
        $token->write();

        $path = ltrim((string) $this->config()->get('link_path'), '/');
        $url = Controller::join_links($base, $path) . '?token=' . urlencode($selector . '.' . $verifier);
        $ttlMinutes = (int) ceil(((int) $this->config()->get('link_ttl_seconds')) / 60);
        $this->deliver($member, LoginMessage::link($url, $ttlMinutes), $request);
    }

    /**
     * Verify a submitted CODE for an e-mail. Returns the Member on success, null
     * otherwise. The caller logs the member in.
     */
    public function verifyCode(string $email, string $code, HTTPRequest $request): ?Member
    {
        $email = $this->normaliseEmail($email);
        $code = trim($code);

        $filter = ['Type' => LoginToken::TYPE_CODE, 'Email' => $email, 'ConsumedAt' => null];
        $sessionToken = (string) $request->getSession()->get(self::SESSION_KEY);
        if ($this->config()->get('bind_to_session')) {
            // This browser's own code (each browser that asked has its own).
            $filter['SessionToken'] = $sessionToken !== '' ? $sessionToken : '-';
        }
        $token = $email === '' ? null : LoginToken::get()->filter($filter)->sort('ID DESC')->first();
        $sessionOk = true;
        if ($token && $this->config()->get('bind_to_session')) {
            $sessionOk = $sessionToken !== '' && hash_equals((string) $token->SessionToken, $sessionToken);
        }
        // Every refusal costs one hash check, like a real one: the response time does not tell
        // whether this address has a pending code.
        if ($code === '' || !$token || $token->isExpired() || !$sessionOk || $this->isCodeLoginPaused($email)) {
            $this->burnHash();
            return null;
        }

        // Count the attempt before checking it, in one statement: parallel guesses cannot get past max_attempts.
        $max = max(1, (int) $this->config()->get('max_attempts'));
        if (!$this->reserveAttempt($token, $max)) {
            $this->burnHash();
            $this->consumeOnce($token, false);
            return null;
        }

        if (!password_verify($code, (string) $token->SecretHash)) {
            if ($this->attemptsOf($token) >= $max) {
                $this->consumeOnce($token, false);
            }
            $this->logger()?->notice('passwordless: bad code', ['member' => $token->MemberID, 'ip' => $this->ip($request)]);
            return null;
        }

        // Single use: of parallel requests with the right code, only one gets through.
        if (!$this->consumeOnce($token, true)) {
            return null;
        }
        if ($this->config()->get('bind_to_session')) {
            $request->getSession()->clear(self::SESSION_KEY);
        }

        // The member may have been deleted after the code was issued (a has_one then
        // returns an empty Member), or may no longer be allowed in.
        $member = $token->Member();
        if (!$member || !$member->exists() || !$this->mayLogIn($member)) {
            $this->logger()?->warning('passwordless: code for a member who may not sign in', ['member' => $token->MemberID]);
            return null;
        }

        $this->logger()?->info('passwordless: code login ok', ['member' => $member->ID, 'ip' => $this->ip($request)]);

        return $member;
    }

    /**
     * Whether this member may sign in without a password right now: the project's resolver still
     * returns them for their address, and Silverstripe allows the login (not locked out, no extension
     * against it). Checked again at the moment of login, not only when the code or link was sent.
     */
    public function mayLogIn(Member $member): bool
    {
        if (!$member->exists() || !$member->Email || !$member->validateCanLogin()->isValid()) {
            return false;
        }
        $resolved = Injector::inst()->get(OtpMemberResolver::class)->memberForEmail($this->normaliseEmail((string) $member->Email));
        return $resolved && (int) $resolved->ID === (int) $member->ID;
    }

    /**
     * Validate a LINK token (selector.verifier) WITHOUT consuming it — used to
     * render the confirm page. Returns the token, or null if invalid/expired.
     */
    public function findValidLinkToken(string $token): ?LoginToken
    {
        $token = trim($token);
        if (!str_contains($token, '.')) {
            return null;
        }
        [$selector, $verifier] = explode('.', $token, 2);
        if ($selector === '' || $verifier === '') {
            return null;
        }

        $row = LoginToken::get()
            ->filter(['Type' => LoginToken::TYPE_LINK, 'Selector' => $selector, 'ConsumedAt' => null])
            ->first();
        if (!$row || !$row->isUsable()) {
            return null;
        }
        if (!password_verify($verifier, (string) $row->SecretHash)) {
            return null;
        }
        return $row;
    }

    /** Mark a token used (call once the member is actually logged in). */
    public function consume(LoginToken $token): void
    {
        $token->ConsumedAt = DBDatetime::now()->getValue();
        $token->write();
    }

    /**
     * Mark a token used in one statement, only if nobody did yet. Returns whether this call did it, so
     * a code or link logs in at most once even with parallel requests. $verified: a successful login.
     */
    public function consumeOnce(LoginToken $token, bool $verified): bool
    {
        $now = DBDatetime::now()->getValue();
        DB::prepared_query(
            'UPDATE "' . $this->tokenTable() . '" SET "ConsumedAt" = ?, "VerifiedAt" = ? WHERE "ID" = ? AND "ConsumedAt" IS NULL',
            [$now, $verified ? $now : null, (int) $token->ID]
        );
        $done = DB::affected_rows() === 1;
        if ($done) {
            $token->ConsumedAt = $now;
            $token->VerifiedAt = $verified ? $now : null;
        }
        return $done;
    }

    /**
     * Delete consumed/expired tokens. Call from a scheduled cleanup task. Tokens younger than the
     * per-address windows stay, because the hourly cap and the guessing pause count them.
     */
    public function purgeStale(): int
    {
        $now = DBDatetime::now();
        $keep = max(
            (int) $this->config()->get('email_window_seconds'),
            (int) $this->config()->get('failed_attempts_window_seconds')
        );
        $stale = LoginToken::get()
            ->filterAny([
                'ConsumedAt:not' => null,
                'ExpiresAt:LessThan' => $now->getValue(),
            ])
            ->filter('Created:LessThan', date('Y-m-d H:i:s', $now->getTimestamp() - max(0, $keep)));
        $count = 0;
        foreach ($stale as $token) {
            $token->delete();
            $count++;
        }
        return $count;
    }

    /**
     * Shared front half of a request: rate-limit, resolve the member, cooldown, pause
     * and channel checks. Returns [Member, normalisedEmail] or [null, '']. Every refusal
     * costs one hash, like issuing a secret does, so the response time does not reveal
     * whether the address exists.
     */
    private function beginRequest(string $email, HTTPRequest $request, string $type): array
    {
        $email = $this->normaliseEmail($email);
        if ($email === '' || !$this->passesIpRateLimit($request)) {
            $this->burnHash();
            return [null, ''];
        }

        $member = Injector::inst()->get(OtpMemberResolver::class)->memberForEmail($email);
        if (!$member || !$member->Email) {
            $this->burnHash();
            return [null, ''];
        }
        $memberEmail = $this->normaliseEmail($member->Email);

        $paused = $type === LoginToken::TYPE_CODE && $this->isCodeLoginPaused($memberEmail);
        if ($paused) {
            $this->logger()?->warning('passwordless: code login paused after repeated wrong codes', ['member' => $member->ID]);
        }
        if ($paused
            || !$this->passesEmailCooldown($memberEmail)
            || !$this->passesEmailRateLimit($memberEmail, (int) $member->ID)
            || !Injector::inst()->get(OtpDeliveryChannel::class)->canDeliver($member)
        ) {
            $this->burnHash();
            return [null, ''];
        }
        return [$member, $memberEmail];
    }

    /**
     * Whether code login is paused for this address: max_failed_attempts wrong codes in a row,
     * counted since its last successful code login within the window.
     */
    public function isCodeLoginPaused(string $email): bool
    {
        $max = (int) $this->config()->get('max_failed_attempts');
        if ($max <= 0) {
            return false;
        }
        $email = $this->normaliseEmail($email);
        $since = date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() - max(60, (int) $this->config()->get('failed_attempts_window_seconds')));
        $codes = LoginToken::get()->filter(['Email' => $email, 'Type' => LoginToken::TYPE_CODE, 'Created:GreaterThan' => $since]);
        $lastSuccess = (int) $codes->filter('VerifiedAt:not', null)->max('ID');
        return (int) $codes->filter('ID:GreaterThan', $lastSuccess)->sum('Attempts') >= $max;
    }

    private function deliver(Member $member, LoginMessage $message, HTTPRequest $request): void
    {
        $ip = $this->ip($request);
        $send = function () use ($member, $message, $ip): void {
            try {
                Injector::inst()->get(OtpDeliveryChannel::class)->deliver($member, $message);
                $this->logger()?->info('passwordless: message sent', [
                    'member' => $member->ID,
                    'type' => $message->type,
                    'ip' => $ip,
                ]);
            } catch (Throwable $e) {
                $this->logger()?->error('passwordless: delivery failed', ['error' => $e->getMessage()]);
            }
        };

        if ($this->config()->get('deliver_after_response') && function_exists('fastcgi_finish_request') && !Director::is_cli()) {
            register_shutdown_function(function () use ($send): void {
                // Store the session first. PHP does that at the very end, after the e-mail has gone, while the
                // browser already asks for the next page: without its session that one starts over.
                if (session_status() === PHP_SESSION_ACTIVE) {
                    session_write_close();
                }
                fastcgi_finish_request();
                $send();
            });
            return;
        }
        $send();
    }

    private function generateCode(): string
    {
        $length = max(4, (int) $this->config()->get('code_length'));
        $max = (10 ** $length) - 1;
        return str_pad((string) random_int(0, $max), $length, '0', STR_PAD_LEFT);
    }

    private function invalidateActiveFor(string $email, string $type): void
    {
        $active = LoginToken::get()->filter(['Email' => $email, 'Type' => $type, 'ConsumedAt' => null]);
        foreach ($active as $token) {
            $this->consume($token);
        }
    }

    /** Burn ~one bcrypt's worth of time to level the enumeration timing oracle. */
    private function burnHash(): void
    {
        password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT);
    }

    private function passesEmailCooldown(string $email): bool
    {
        $cooldown = (int) $this->config()->get('request_cooldown_seconds');
        if ($cooldown <= 0) {
            return true;
        }
        $recent = LoginToken::get()->filter('Email', $email)->sort('ID DESC')->first();
        if (!$recent) {
            return true;
        }
        return strtotime((string) $recent->Created) <= (DBDatetime::now()->getTimestamp() - $cooldown);
    }

    /** At most email_max_requests codes and links sent to one address within the (sliding) window. */
    private function passesEmailRateLimit(string $email, int $memberID): bool
    {
        $max = (int) $this->config()->get('email_max_requests');
        if ($max <= 0) {
            return true;
        }
        $since = date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() - max(60, (int) $this->config()->get('email_window_seconds')));
        if (LoginToken::get()->filter(['Email' => $email, 'Created:GreaterThan' => $since])->count() < $max) {
            return true;
        }
        $this->logger()?->warning('passwordless: request limit for this address reached', ['member' => $memberID]);
        return false;
    }

    private function passesIpRateLimit(HTTPRequest $request): bool
    {
        $max = (int) $this->config()->get('ip_max_requests');
        if ($max <= 0) {
            return true;
        }
        $window = max(1, (int) $this->config()->get('ip_window_seconds'));
        $cache = Injector::inst()->get(CacheFactory::class)->create('passwordlessLogin');
        // Fixed window bucket: the key rolls over per window, so set() never
        // extends an existing window's expiry. (PSR-16 has no atomic increment,
        // so under heavy parallelism this is best-effort defence-in-depth.)
        $bucket = intdiv(DBDatetime::now()->getTimestamp(), $window);
        $key = 'ip_' . hash('sha256', $this->rateLimitAddress($this->ip($request))) . '_' . $bucket;
        $count = (int) ($cache->get($key) ?? 0);
        if ($count >= $max) {
            return false;
        }
        $cache->set($key, $count + 1, $window);
        return true;
    }

    /**
     * The address the IP limit counts: IPv6 per /64 network, because one connection usually owns a whole
     * /64 and could otherwise use a fresh address for every request. IPv4 (also IPv4-mapped) as is.
     */
    private function rateLimitAddress(string $ip): string
    {
        $bin = @inet_pton($ip);
        if ($bin === false || strlen($bin) !== 16) {
            return $ip;
        }
        if (str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff")) {
            return (string) inet_ntop(substr($bin, 12));
        }
        return inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    private function reserveAttempt(LoginToken $token, int $max): bool
    {
        DB::prepared_query(
            'UPDATE "' . $this->tokenTable() . '" SET "Attempts" = "Attempts" + 1 WHERE "ID" = ? AND "ConsumedAt" IS NULL AND "Attempts" < ?',
            [(int) $token->ID, $max]
        );
        return DB::affected_rows() === 1;
    }

    private function attemptsOf(LoginToken $token): int
    {
        return (int) DB::prepared_query(
            'SELECT "Attempts" FROM "' . $this->tokenTable() . '" WHERE "ID" = ?',
            [(int) $token->ID]
        )->value();
    }

    private function tokenTable(): string
    {
        return DataObject::getSchema()->tableName(LoginToken::class);
    }

    private function expiryFrom(int $ttlSeconds): string
    {
        return date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() + $ttlSeconds);
    }

    private function ip(HTTPRequest $request): string
    {
        return substr((string) $request->getIP(), 0, 45);
    }

    private function normaliseEmail(string $email): string
    {
        return mb_strtolower(trim($email));
    }

    private function logger(): ?LoggerInterface
    {
        try {
            return Injector::inst()->get(LoggerInterface::class);
        } catch (Throwable $e) {
            return null;
        }
    }
}
