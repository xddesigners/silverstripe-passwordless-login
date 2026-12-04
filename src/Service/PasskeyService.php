<?php

namespace XD\PasswordlessLogin\Service;

use Psr\Log\LoggerInterface;
use RuntimeException;
use SilverStripe\Control\Cookie;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\SiteConfig\SiteConfig;
use Symfony\Component\Serializer\Encoder\JsonEncode;
use Symfony\Component\Serializer\Normalizer\AbstractObjectNormalizer;
use Symfony\Component\Serializer\SerializerInterface;
use Throwable;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use XD\PasswordlessLogin\Contract\OtpMemberResolver;
use XD\PasswordlessLogin\Model\Passkey;

/**
 * Passkey (WebAuthn) registration and sign-in, on top of the e-mail code/link
 * login: a member first signs in with a code or link, then adds a passkey; the
 * e-mail methods stay as the way back in when a device is lost.
 *
 * Only discoverable credentials ("passkeys") with user verification are
 * created, so signing in needs no e-mail address: the passkey names the account
 * and the device unlock (fingerprint, face, PIN or device password) is the
 * second factor. Nothing about which accounts exist is revealed.
 *
 * Each ceremony's options (with its random challenge) are kept in the session,
 * expire, and are used once. Verification itself is done by web-auth/webauthn-lib.
 */
class PasskeyService
{
    use Injectable;
    use Configurable;

    /** Off by default: a site opts in (passkeys need HTTPS on a stable domain). */
    private static bool $enabled = false;

    /** WebAuthn relying party ID; null = the site's host. Set to the registrable domain to share passkeys across subdomains. */
    private static ?string $rp_id = null;

    /** Name shown in the passkey dialog; null = SiteConfig title, else the host. */
    private static ?string $rp_name = null;

    /** Origins (scheme://host[:port]) allowed to use the passkeys; empty = the site's own origin. */
    private static array $allowed_origins = [];

    /** Also accept subdomains of the allowed origins. */
    private static bool $allow_subdomains = false;

    /** 'required' (default: a passkey is a full sign-in), or 'preferred'. */
    private static string $user_verification = 'required';

    /** How long the browser waits for the user, and how long a ceremony's challenge stays valid. */
    private static int $timeout_seconds = 300;

    /** After an e-mail code/link login, offer to create a passkey on this device. */
    private static bool $offer_after_login = true;

    /** "Not now" hides the offer in this browser for this many days. */
    private static int $offer_snooze_days = 30;

    /** Adding a passkey needs a sign-in at most this many seconds ago (else confirm by e-mail first). */
    private static int $register_max_age_seconds = 900;

    private static int $max_passkeys_per_member = 20;

    /**
     * Display names for passkey providers by AAGUID (from the community list at
     * github.com/passkeydeveloper/passkey-authenticator-aaguids). Unknown or empty
     * AAGUIDs (e.g. Apple's) get a "<browser> on <system>" name instead.
     */
    private static array $aaguid_names = [
        'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4' => 'Google Password Manager',
        'adce0002-35bc-c60a-648b-0b25f1f05503' => 'Chrome on Mac',
        '08987058-cadc-4b81-b6e1-30de50dcbe96' => 'Windows Hello',
        '9ddd1817-af5a-4672-a2b9-3e3dd95000a9' => 'Windows Hello',
        '6028b017-b1d4-4c02-b4b3-afcdafc96bb2' => 'Windows Hello',
        'dd4ec289-e01d-41c9-bb89-70fa845d4bf2' => 'iCloud Keychain (Managed)',
        'd3452668-01fd-4c12-926c-83a4204853aa' => 'Microsoft Password Manager',
        'bada5566-a7aa-401f-bd96-45619a55120d' => '1Password',
        'd548826e-79b4-db40-a3d8-11116f7e8349' => 'Bitwarden',
        '531126d6-e717-415c-9320-3d9aa6981239' => 'Dashlane',
        'b84e4048-15dc-4dd0-8640-f4f60813c8af' => 'NordPass',
        '0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6' => 'Keeper',
        'f3809540-7f14-49c1-a8b3-8f813b225541' => 'Enpass',
        '50726f74-6f6e-5061-7373-50726f746f6e' => 'Proton Pass',
        'fdb141b2-5d84-443e-8a35-4698c205a502' => 'KeePassXC',
        '53414d53-554e-4700-0000-000000000000' => 'Samsung Pass',
    ];

    public const TYPE_CREATE = 'create';
    public const TYPE_GET = 'get';

    /**
     * Whether to offer a passkey after an e-mail login, per browser: "later" after "Not now" (for
     * offer_snooze_days), or "passkey-<hash of its credential ID>" after a passkey was created here (no offer
     * while that passkey exists; once it is removed, the offer comes back).
     */
    public const OFFER_COOKIE = 'pwl_passkey_offer';

    private const OFFER_LATER = 'later';
    private const OFFER_PASSKEY = 'passkey-';

    private const S_CEREMONY = 'PasswordlessLogin.Passkey.';
    private const S_FRESH = 'PasswordlessLogin.FreshLogin';

    private ?SerializerInterface $serializer = null;

    public function isEnabled(): bool
    {
        return (bool) $this->config()->get('enabled');
    }

    // ------------------------------------------------------------ sign in

    /**
     * Options for navigator.credentials.get(), as JSON. Empty allowCredentials:
     * the browser offers every passkey it has for this site (discoverable).
     */
    public function requestOptionsJson(HTTPRequest $request): string
    {
        $options = PublicKeyCredentialRequestOptions::create(
            random_bytes(32),
            $this->rpId(),
            [],
            $this->userVerification(),
            $this->timeoutMs()
        );
        return $this->storeCeremony($request, self::TYPE_GET, $options, 0);
    }

    /**
     * Verify a navigator.credentials.get() result (PublicKeyCredential JSON).
     * Returns the member to log in, or null. Never says why it failed, with one
     * exception: when this site does not know the passkey at all, its ID (base64url)
     * is put in $unknownCredentialId, so the browser can be told to stop offering it
     * (WebAuthn Signal API). That says nothing about accounts, only about a passkey
     * the visitor's own browser holds.
     */
    public function authenticate(string $credentialJson, HTTPRequest $request, ?string &$unknownCredentialId = null): ?Member
    {
        $unknownCredentialId = null;
        $ceremony = $this->takeCeremony($request, self::TYPE_GET);
        if (!$ceremony) {
            $this->logger()?->notice('passwordless: passkey sign-in without a valid challenge', ['ip' => $this->ip($request)]);
            return null;
        }

        try {
            /** @var PublicKeyCredentialRequestOptions $options */
            $options = $this->serializer()->deserialize($ceremony['options'], PublicKeyCredentialRequestOptions::class, 'json');
            $credential = $this->serializer()->deserialize($credentialJson, PublicKeyCredential::class, 'json');
            $response = $credential->response;
            if (!$response instanceof AuthenticatorAssertionResponse) {
                throw new RuntimeException('not an assertion');
            }

            $passkey = Passkey::get()->filter('CredentialIDHash', Passkey::hashCredentialID($credential->rawId))->first();
            if (!$passkey) {
                $this->logger()?->notice('passwordless: unknown passkey', ['ip' => $this->ip($request)]);
                $unknownCredentialId = $this->base64url($credential->rawId);
                return null;
            }
            $member = $passkey->Member();
            if (!$member || !$member->exists()) {
                return null;
            }

            $record = AuthenticatorAssertionResponseValidator::create($this->ceremonies()->requestCeremony())->check(
                $this->record($passkey),
                $response,
                $options,
                $this->rpId(),
                null
            );

            // The project's "who may sign in" rule still applies (e.g. a member who
            // left the allowed group keeps their passkey but can no longer use it).
            if (!$this->isEligible($member)) {
                $this->logger()?->notice('passwordless: passkey of a member who may not sign in', ['member' => $member->ID]);
                return null;
            }

            $passkey->Record = $this->serializer()->serialize($record, 'json');
            $passkey->BackedUp = (bool) $record->backupStatus;
            $passkey->LastUsedAt = DBDatetime::now()->getValue();
            $passkey->write();

            $this->logger()?->info('passwordless: passkey login ok', ['member' => $member->ID, 'ip' => $this->ip($request)]);
            return $member;
        } catch (Throwable $e) {
            $this->logger()?->notice('passwordless: passkey sign-in failed', [
                'error' => $e->getMessage(),
                'ip' => $this->ip($request),
            ]);
            return null;
        }
    }

    // ------------------------------------------------------------ register

    /**
     * Options for navigator.credentials.create() for this member, as JSON.
     * Excludes the member's existing passkeys so a device is not registered twice.
     */
    public function creationOptionsJson(Member $member, HTTPRequest $request): string
    {
        $exclude = [];
        foreach ($member->Passkeys() as $passkey) {
            try {
                $exclude[] = $this->record($passkey)->getPublicKeyCredentialDescriptor();
            } catch (Throwable $e) {
                // An unreadable record must not block adding a new passkey.
            }
        }

        $options = PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create($this->rpName(), $this->rpId()),
            PublicKeyCredentialUserEntity::create(
                (string) $member->Email,
                $this->userHandleFor($member),
                trim((string) $member->getName()) ?: (string) $member->Email
            ),
            random_bytes(32),
            [
                PublicKeyCredentialParameters::createPk(-7),   // ES256
                PublicKeyCredentialParameters::createPk(-257), // RS256 (Windows Hello)
            ],
            AuthenticatorSelectionCriteria::create(
                null,
                $this->userVerification(),
                AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED
            ),
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            $exclude,
            $this->timeoutMs()
        );
        return $this->storeCeremony($request, self::TYPE_CREATE, $options, (int) $member->ID);
    }

    /**
     * Verify a navigator.credentials.create() result and store the passkey.
     *
     * @throws RuntimeException when the result is not valid (message is for logs, not for the visitor)
     */
    public function register(Member $member, string $credentialJson, HTTPRequest $request): Passkey
    {
        $ceremony = $this->takeCeremony($request, self::TYPE_CREATE);
        if (!$ceremony || (int) $ceremony['member'] !== (int) $member->ID) {
            throw new RuntimeException('No pending passkey registration for this member');
        }
        if ($member->Passkeys()->count() >= (int) $this->config()->get('max_passkeys_per_member')) {
            throw new RuntimeException('Passkey limit reached');
        }

        try {
            /** @var PublicKeyCredentialCreationOptions $options */
            $options = $this->serializer()->deserialize($ceremony['options'], PublicKeyCredentialCreationOptions::class, 'json');
            $credential = $this->serializer()->deserialize($credentialJson, PublicKeyCredential::class, 'json');
            $response = $credential->response;
            if (!$response instanceof AuthenticatorAttestationResponse) {
                throw new RuntimeException('not an attestation');
            }
            $record = AuthenticatorAttestationResponseValidator::create($this->ceremonies()->creationCeremony())->check(
                $response,
                $options,
                $this->rpId()
            );
        } catch (Throwable $e) {
            $this->logger()?->notice('passwordless: passkey registration failed', [
                'member' => $member->ID,
                'error' => $e->getMessage(),
            ]);
            throw new RuntimeException('Passkey registration failed: ' . $e->getMessage(), 0, $e);
        }

        $hash = Passkey::hashCredentialID($record->publicKeyCredentialId);
        if (Passkey::get()->filter('CredentialIDHash', $hash)->exists()) {
            throw new RuntimeException('This passkey is already registered');
        }

        $passkey = Passkey::create();
        $passkey->MemberID = $member->ID;
        $passkey->CredentialIDHash = $hash;
        $passkey->UserHandle = $this->base64url($record->userHandle);
        $passkey->Record = $this->serializer()->serialize($record, 'json');
        $passkey->AAGUID = $record->aaguid->toRfc4122();
        $passkey->BackedUp = (bool) $record->backupStatus;
        $passkey->Name = $this->nameFor($passkey->AAGUID, (string) $request->getHeader('User-Agent'));
        $passkey->write();

        $this->logger()?->info('passwordless: passkey added', ['member' => $member->ID, 'passkey' => $passkey->ID]);
        return $passkey;
    }

    // ------------------------------------------------------------ signals

    /**
     * The member's passkeys as the WebAuthn Signal API wants them: per user handle, the IDs
     * (base64url) of the passkeys this site still accepts. passkeys.js hands this to
     * PublicKeyCredential.signalAllAcceptedCredentials(), and the browser's passkey manager
     * then hides that account's other passkeys for this site, e.g. one just removed here.
     *
     * $removedHandles: user handles of passkeys that were just removed, so the browser also
     * hears about a handle that has no passkeys left (an empty list). A handle with a passkey
     * that cannot be read is left out: the browser is never told to drop a passkey that still
     * exists here.
     *
     * @param string[] $removedHandles
     * @return array<int, array{rpId: string, userId: string, credentialIds: string[]}>
     */
    public function acceptedCredentials(Member $member, array $removedHandles = []): array
    {
        $accepted = [];
        $unreadable = [];
        foreach ($member->Passkeys() as $passkey) {
            $handle = (string) $passkey->UserHandle;
            if ($handle === '') {
                continue;
            }
            $accepted[$handle] ??= [];
            try {
                $accepted[$handle][] = $this->base64url($this->record($passkey)->publicKeyCredentialId);
            } catch (Throwable $e) {
                $unreadable[$handle] = true;
            }
        }
        foreach ($removedHandles as $handle) {
            if (is_string($handle) && $handle !== '') {
                $accepted[$handle] ??= [];
            }
        }

        $signals = [];
        foreach ($accepted as $handle => $ids) {
            if (!isset($unreadable[$handle])) {
                $signals[] = ['rpId' => $this->rpId(), 'userId' => (string) $handle, 'credentialIds' => $ids];
            }
        }
        return $signals;
    }

    // ------------------------------------------------- login freshness / offer

    /** Remember that this session just signed in (code, link or passkey). */
    public function markFreshLogin(Member $member, HTTPRequest $request): void
    {
        $request->getSession()->set(self::S_FRESH, [
            'member' => (int) $member->ID,
            'at' => DBDatetime::now()->getTimestamp(),
        ]);
    }

    /** Whether this session signed in recently enough to add a passkey. */
    public function hasFreshLogin(Member $member, HTTPRequest $request): bool
    {
        $fresh = $request->getSession()->get(self::S_FRESH);
        if (!is_array($fresh) || (int) ($fresh['member'] ?? 0) !== (int) $member->ID) {
            return false;
        }
        $maxAge = (int) $this->config()->get('register_max_age_seconds');
        return DBDatetime::now()->getTimestamp() - (int) ($fresh['at'] ?? 0) <= $maxAge;
    }

    /**
     * Whether browsers allow passkeys on this site at all: over HTTPS, or on localhost. On plain http
     * elsewhere (e.g. a local *.test site) they refuse them, so there is nothing to offer.
     */
    public function isPossibleHere(): bool
    {
        if (Director::is_https()) {
            return true;
        }
        $host = strtolower(trim((string) Director::hostName(), '[]'));
        return in_array($host, ['localhost', '127.0.0.1', '::1'], true) || str_ends_with($host, '.localhost');
    }

    /** Whether to offer creating a passkey right after an e-mail code/link login. */
    public function shouldOffer(Member $member): bool
    {
        if (!$this->isEnabled()
            || !$this->isPossibleHere()
            || !$this->config()->get('offer_after_login')
            || $member->Passkeys()->count() >= (int) $this->config()->get('max_passkeys_per_member')
        ) {
            return false;
        }
        $cookie = (string) Cookie::get(self::OFFER_COOKIE);
        if ($cookie === self::OFFER_LATER) {
            return false;
        }
        if (str_starts_with($cookie, self::OFFER_PASSKEY)) {
            // This browser made a passkey: offer again only once it is gone (removed, or another member here).
            $hash = substr($cookie, strlen(self::OFFER_PASSKEY));
            return !$member->Passkeys()->filter('CredentialIDHash', $hash)->exists();
        }
        return true;
    }

    /** "Not now": don't offer a passkey in this browser for the configured number of days. */
    public function snoozeOffer(): void
    {
        $this->setOfferCookie(self::OFFER_LATER);
    }

    /** A passkey was just made in this browser: no offer here while it exists. */
    public function rememberPasskeyMadeHere(Passkey $passkey): void
    {
        $this->setOfferCookie(self::OFFER_PASSKEY . $passkey->CredentialIDHash);
    }

    private function setOfferCookie(string $value): void
    {
        $days = max(1, (int) $this->config()->get('offer_snooze_days'));
        Cookie::set(self::OFFER_COOKIE, $value, $days, null, null, Director::is_https(), true);
    }

    public function isEligible(Member $member): bool
    {
        if (!$member->exists() || !$member->Email || !$member->validateCanLogin()->isValid()) {
            return false;
        }
        $resolved = Injector::inst()->get(OtpMemberResolver::class)->memberForEmail(mb_strtolower(trim($member->Email)));
        return $resolved && (int) $resolved->ID === (int) $member->ID;
    }

    // ----------------------------------------------------------- internals

    public function rpId(): string
    {
        $configured = (string) $this->config()->get('rp_id');
        return $configured !== '' ? $configured : (string) Director::hostName();
    }

    private function rpName(): string
    {
        $configured = (string) $this->config()->get('rp_name');
        if ($configured !== '') {
            return $configured;
        }
        if (class_exists(SiteConfig::class)) {
            $title = trim((string) SiteConfig::current_site_config()->Title);
            if ($title !== '') {
                return $title;
            }
        }
        return $this->rpId();
    }

    /** @return string[] */
    private function allowedOrigins(): array
    {
        $origins = array_values(array_filter((array) $this->config()->get('allowed_origins')));
        return $origins ?: [rtrim((string) Director::protocolAndHost(), '/')];
    }

    private function userVerification(): string
    {
        $value = (string) $this->config()->get('user_verification');
        return in_array($value, ['required', 'preferred'], true) ? $value : 'required';
    }

    private function timeoutMs(): int
    {
        return max(30, (int) $this->config()->get('timeout_seconds')) * 1000;
    }

    /** The member's WebAuthn user handle: random, stable across their passkeys, no personal data. */
    private function userHandleFor(Member $member): string
    {
        foreach ($member->Passkeys() as $passkey) {
            $handle = $this->base64urlDecode((string) $passkey->UserHandle);
            if ($handle !== '') {
                return $handle;
            }
        }
        return random_bytes(32);
    }

    private function storeCeremony(HTTPRequest $request, string $type, object $options, int $memberID): string
    {
        $json = $this->serializer()->serialize($options, 'json', [
            AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
            JsonEncode::OPTIONS => JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        ]);
        $request->getSession()->set(self::S_CEREMONY . $type, [
            'options' => $json,
            'member' => $memberID,
            'expires' => DBDatetime::now()->getTimestamp() + (int) ceil($this->timeoutMs() / 1000),
        ]);
        return $json;
    }

    /** Fetch and clear a pending ceremony: every challenge is used at most once. */
    private function takeCeremony(HTTPRequest $request, string $type): ?array
    {
        $session = $request->getSession();
        $ceremony = $session->get(self::S_CEREMONY . $type);
        $session->clear(self::S_CEREMONY . $type);
        if (!is_array($ceremony) || empty($ceremony['options'])) {
            return null;
        }
        if ((int) ($ceremony['expires'] ?? 0) < DBDatetime::now()->getTimestamp()) {
            return null;
        }
        return $ceremony;
    }

    private function record(Passkey $passkey): CredentialRecord
    {
        return $this->serializer()->deserialize((string) $passkey->Record, CredentialRecord::class, 'json');
    }

    private function ceremonies(): CeremonyStepManagerFactory
    {
        $factory = new CeremonyStepManagerFactory();
        $factory->setAllowedOrigins($this->allowedOrigins(), (bool) $this->config()->get('allow_subdomains'));
        return $factory;
    }

    private function serializer(): SerializerInterface
    {
        if (!$this->serializer) {
            $manager = AttestationStatementSupportManager::create([NoneAttestationStatementSupport::create()]);
            $this->serializer = (new WebauthnSerializerFactory($manager))->create();
        }
        return $this->serializer;
    }

    /** A name for a new passkey: the provider when its AAGUID is known, else browser and system. */
    private function nameFor(string $aaguid, string $userAgent): string
    {
        $names = (array) $this->config()->get('aaguid_names');
        if (isset($names[strtolower($aaguid)])) {
            return (string) $names[strtolower($aaguid)];
        }

        $browser = match (true) {
            str_contains($userAgent, 'Edg/') => 'Edge',
            str_contains($userAgent, 'OPR/') => 'Opera',
            str_contains($userAgent, 'Firefox/') => 'Firefox',
            str_contains($userAgent, 'Chrome/') || str_contains($userAgent, 'CriOS/') => 'Chrome',
            str_contains($userAgent, 'Safari/') => 'Safari',
            default => '',
        };
        $system = match (true) {
            str_contains($userAgent, 'iPhone') => 'iPhone',
            str_contains($userAgent, 'iPad') => 'iPad',
            str_contains($userAgent, 'Android') => 'Android',
            str_contains($userAgent, 'Windows') => 'Windows',
            str_contains($userAgent, 'CrOS') => 'ChromeOS',
            str_contains($userAgent, 'Mac OS X') || str_contains($userAgent, 'Macintosh') => 'macOS',
            str_contains($userAgent, 'Linux') => 'Linux',
            default => '',
        };

        if ($browser !== '' && $system !== '') {
            return _t(__CLASS__ . '.DeviceName', '{browser} on {system}', ['browser' => $browser, 'system' => $system]);
        }
        return _t(__CLASS__ . '.DefaultName', 'Passkey');
    }

    private function base64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private function base64urlDecode(string $value): string
    {
        return (string) base64_decode(strtr($value, '-_', '+/'), true);
    }

    private function ip(HTTPRequest $request): string
    {
        return substr((string) $request->getIP(), 0, 45);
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
