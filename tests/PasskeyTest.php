<?php

namespace XD\PasswordlessLogin\Tests;

use SilverStripe\Core\Config\Config;
use SilverStripe\Security\Security;
use XD\PasswordlessLogin\Security\ScopedSecurity;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\Dev\TestOnly;
use SilverStripe\Forms\GridField\GridField;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use XD\PasswordlessLogin\Contract\OtpMemberResolver;
use XD\PasswordlessLogin\Model\LoginToken;
use XD\PasswordlessLogin\Model\Passkey;
use XD\PasswordlessLogin\View\PasskeyTemplateGlobals;
use XD\PasswordlessLogin\Service\PasskeyService;

/**
 * Passkeys end to end against a software authenticator: a real P-256 key pair,
 * real CBOR attestation objects and real ES256 signatures, so the WebAuthn
 * library verifies exactly what a browser would send.
 */
class PasskeyTest extends FunctionalTest
{
    protected $usesDatabase = true;

    protected $autoFollowRedirection = false;

    private const ORIGIN = 'https://passkeys.example.test';
    private const RP_ID = 'passkeys.example.test';
    private const BASE = 'Security/login/passwordless/passkey/';
    private const SAFARI_MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15';

    /** @var \OpenSSLAsymmetricKey */
    private $key;

    private string $credentialID = '';

    private string $userHandle = '';

    private int $signCount = 0;

    protected function setUp(): void
    {
        parent::setUp();
        PasskeyService::config()->set('enabled', true);
        PasskeyService::config()->set('rp_id', self::RP_ID);
        PasskeyService::config()->set('allowed_origins', [self::ORIGIN]);
        $this->logOut();
        $this->key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $this->credentialID = random_bytes(16);
        $this->signCount = 0;
    }

    // ----------------------------------------------------------------- tests

    public function testRegisterThenSignIn(): void
    {
        $member = $this->member();
        $this->logInFresh($member);
        $passkey = $this->register();

        $this->assertSame((int) $member->ID, (int) $passkey->MemberID);
        $this->assertSame('Safari on macOS', $passkey->Name, 'unknown AAGUID: named after browser and system');
        $this->assertTrue((bool) $passkey->BackedUp);

        $this->signOut();
        $response = $this->signIn();
        $this->assertSame(200, $response->getStatusCode(), (string) $response->getBody());
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'));
        $result = json_decode((string) $response->getBody(), true);
        $this->assertArrayHasKey('redirect', $result);
        $this->assertSame([[
            'rpId' => self::RP_ID,
            'userId' => $this->base64url($this->userHandle),
            'credentialIds' => [$this->base64url($this->credentialID)],
        ]], $result['signals'], 'the browser hears which passkeys the site accepts');

        $passkey = Passkey::get()->byID($passkey->ID);
        $this->assertNotEmpty($passkey->LastUsedAt);
        $this->assertSame(1, json_decode($passkey->Record, true)['counter']);
    }

    public function testSignInNeverSendsTheBrowserOffSite(): void
    {
        $this->logInFresh($this->member());
        $this->register();

        // "/<tab>/evil.com" passes Director::is_site_url(), and a browser reads it as "//evil.com".
        foreach (["/\t/evil.example", "/\n/evil.example", '/\\evil.example'] as $back) {
            $this->signOut();
            $this->session()->set('PasswordlessLogin.BackURL', $back);
            $redirect = json_decode((string) $this->signIn()->getBody(), true)['redirect'];
            $this->assertStringStartsWith(Director::absoluteBaseURL(), $redirect);
            $this->assertStringNotContainsString('evil.example', $redirect);
        }

        $this->signOut();
        $this->session()->set('PasswordlessLogin.BackURL', '/members/area');
        $redirect = json_decode((string) $this->signIn()->getBody(), true)['redirect'];
        $this->assertSame(Director::absoluteURL('/members/area'), $redirect, 'a page of this site is kept');
    }

    public function testChallengeIsSingleUse(): void
    {
        $this->logInFresh($this->member());
        $this->register();
        $this->signOut();

        $options = $this->options();
        $assertion = $this->assertion($options['challenge']);
        $this->assertSame(200, $this->postJson('login', $assertion)->getStatusCode());

        $this->signOut();
        $this->assertSame(400, $this->postJson('login', $assertion)->getStatusCode(), 'replay without a new challenge');

        $this->options();
        $this->assertSame(400, $this->postJson('login', $assertion)->getStatusCode(), 'replay against another challenge');
        $this->assertEmpty($this->session()->get('loggedInAs'));
    }

    public function testWrongOriginIsRejected(): void
    {
        $this->logInFresh($this->member());
        $this->register();
        $this->signOut();

        $options = $this->options();
        $response = $this->postJson('login', $this->assertion($options['challenge'], 'https://evil.example.test'));
        $this->assertSame(400, $response->getStatusCode());
        $this->assertEmpty($this->session()->get('loggedInAs'));
    }

    public function testSignInWithoutUserVerificationIsRejected(): void
    {
        $this->logInFresh($this->member());
        $this->register();
        $this->signOut();

        $options = $this->options();
        $response = $this->postJson('login', $this->assertion($options['challenge'], self::ORIGIN, 0x19)); // UP, BE, BS: no UV
        $this->assertSame(400, $response->getStatusCode(), 'touching the key without fingerprint/PIN is not enough');
        $this->assertEmpty($this->session()->get('loggedInAs'));
    }

    public function testSignatureByAnotherKeyIsRejected(): void
    {
        $this->logInFresh($this->member());
        $this->register();
        $this->signOut();

        $this->key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $options = $this->options();
        $response = $this->postJson('login', $this->assertion($options['challenge']));
        $this->assertSame(400, $response->getStatusCode());
        $this->assertEmpty($this->session()->get('loggedInAs'));
        $this->assertArrayNotHasKey('unknownCredential', json_decode((string) $response->getBody(), true), 'the passkey is known: never tell the browser to drop it');
    }

    public function testUnknownPasskeyIsRejected(): void
    {
        $this->logInFresh($this->member());
        $this->register();
        $this->signOut();

        $this->credentialID = random_bytes(16);
        $options = $this->options();
        $response = $this->postJson('login', $this->assertion($options['challenge']));
        $this->assertSame(400, $response->getStatusCode());
        $this->assertSame(
            ['rpId' => self::RP_ID, 'credentialId' => $this->base64url($this->credentialID)],
            json_decode((string) $response->getBody(), true)['unknownCredential'],
            'the browser can stop offering a passkey the site does not know'
        );
    }

    public function testRemovedPasskeyIsSignalledOnTheNextPage(): void
    {
        $member = $this->member();
        $this->logInFresh($member);
        $passkey = $this->register();
        $handle = $this->base64url($this->userHandle);

        $this->assertSame(
            [['rpId' => self::RP_ID, 'userId' => $handle, 'credentialIds' => [$this->base64url($this->credentialID)]]],
            $this->pageSignals()
        );

        $this->post(self::BASE . 'remove', ['ID' => $passkey->ID], ['User-Agent' => self::SAFARI_MAC]);
        $this->assertSame(
            [['rpId' => self::RP_ID, 'userId' => $handle, 'credentialIds' => []]],
            $this->pageSignals(),
            'no passkeys left for this account: the browser hides the removed one'
        );
        $this->assertSame([], $this->pageSignals(), 'said once');
    }

    public function testMemberWhoMayNoLongerSignInIsRejected(): void
    {
        $this->logInFresh($this->member());
        $this->register();
        $this->signOut();

        Injector::inst()->registerService(new DenyAllResolver(), OtpMemberResolver::class);
        $options = $this->options();
        $this->assertSame(400, $this->postJson('login', $this->assertion($options['challenge']))->getStatusCode());
        $this->assertEmpty($this->session()->get('loggedInAs'));
    }

    public function testAddingAPasskeyNeedsARecentLogin(): void
    {
        $member = $this->member();
        $this->session()->set('loggedInAs', $member->ID);
        $this->assertSame(403, $this->postJson('register-options')->getStatusCode(), 'logged in, but not just now');

        $this->signOut();
        $this->assertSame(403, $this->postJson('register-options')->getStatusCode(), 'not logged in');
    }

    public function testDisabledByDefault(): void
    {
        PasskeyService::config()->set('enabled', false);
        $this->assertSame(404, $this->postJson('options')->getStatusCode());
        $this->assertStringNotContainsString('data-passkey-login', (string) $this->get('Security/login/passwordless')->getBody());
    }

    public function testLoginPageOffersPasskeys(): void
    {
        $body = (string) $this->get('Security/login/passwordless')->getBody();
        $this->assertStringContainsString('data-passkey-login', $body);
        $this->assertStringContainsString('autocomplete="username webauthn"', $body);
    }

    public function testSetupAndManagePagesRender(): void
    {
        $member = $this->member();
        $this->logInFresh($member);

        $setup = $this->get(self::BASE . 'setup', null, ['User-Agent' => self::SAFARI_MAC]);
        $this->assertSame(200, $setup->getStatusCode());
        $this->assertStringContainsString('<div class="passwordless-login__passkey-register" data-passkey-register', (string) $setup->getBody(), 'rendered as HTML, not escaped');
        $this->assertStringContainsString('/passkey/skip', (string) $setup->getBody());
        $this->assertStringContainsString('Create a passkey', (string) $setup->getBody());

        $this->register();
        $manage = (string) $this->get(self::BASE, null, ['User-Agent' => self::SAFARI_MAC])->getBody();
        $this->assertStringContainsString('Safari on macOS', $manage);
        $this->assertStringContainsString('Create new passkey', $manage);
        $this->assertStringContainsString('<div class="passwordless-login__passkey-register" data-passkey-register', $manage, 'fresh login: can add another');
        $this->assertStringContainsString('name="ID"', $manage, 'remove button');

        $this->session()->clear('PasswordlessLogin.FreshLogin');
        $manage = (string) $this->get(self::BASE, null, ['User-Agent' => self::SAFARI_MAC])->getBody();
        $this->assertStringNotContainsString('data-passkey-register', $manage);
        $this->assertStringContainsString('/passkey/confirm', $manage, 'not fresh: confirm by e-mail first');
    }

    public function testCmsShowsAMembersPasskeys(): void
    {
        $member = $this->member();
        $this->logInFresh($member);
        $this->register();

        $grid = Member::get()->byID($member->ID)->getCMSFields()->dataFieldByName('Passkeys');
        $this->assertInstanceOf(GridField::class, $grid);
        $this->assertSame(1, $grid->getList()->count());
    }

    public function testCmsLinksToThePasskeysPageOnYourOwnProfile(): void
    {
        $member = $this->member();
        $other = $this->member();
        $this->logInAs($member);

        $own = Member::get()->byID($member->ID)->getCMSFields()->fieldByName('Root.Passkeys.PasskeysAdd');
        $this->assertNotNull($own, 'own profile: link to add a passkey');
        $this->assertStringContainsString('/Security/login/passwordless/passkey', $own->getContent());
        $this->assertNull(
            Member::get()->byID($other->ID)->getCMSFields()->fieldByName('Root.Passkeys.PasskeysAdd'),
            'someone else\'s passkeys can only be made by them'
        );
    }

    public function testPasskeysLinkForTemplates(): void
    {
        $this->assertSame('', PasskeyTemplateGlobals::passkeysLink(), 'nobody signed in');

        $this->logInAs($this->member());
        $this->assertStringEndsWith('/Security/login/passwordless/passkey', PasskeyTemplateGlobals::passkeysLink());
        $this->assertArrayHasKey('PasskeysLink', PasskeyTemplateGlobals::get_template_global_variables());

        PasskeyService::config()->set('enabled', false);
        $this->assertSame('', PasskeyTemplateGlobals::passkeysLink(), 'passkeys off');
    }

    public function testMemberCanOnlyRemoveOwnPasskeys(): void
    {
        $owner = $this->member();
        $this->logInFresh($owner);
        $passkey = $this->register();

        $this->session()->set('loggedInAs', $this->member()->ID);
        $this->post(self::BASE . 'remove', ['ID' => $passkey->ID], ['User-Agent' => self::SAFARI_MAC]);
        $this->assertNotNull(Passkey::get()->byID($passkey->ID), 'another member cannot remove it');

        $this->session()->set('loggedInAs', $owner->ID);
        $this->post(self::BASE . 'remove', ['ID' => $passkey->ID], ['User-Agent' => self::SAFARI_MAC]);
        $this->assertNull(Passkey::get()->byID($passkey->ID));
    }

    public function testEmailLoginOffersAPasskeyUnlessSnoozed(): void
    {
        $member = $this->member();
        $this->assertStringEndsWith('/passkey/setup', $this->linkLogin($member));

        $this->signOut();
        $this->get(self::BASE . 'skip');
        $this->assertStringEndsNotWith('/passkey/setup', $this->linkLogin($member), 'not offered again after "Not now"');
    }

    public function testPasskeysPageWorksAfterAnAdminLogin(): void
    {
        // With ScopedSecurity, a login on its way to /admin only offers the password form; the passkeys
        // page (linked from the CMS) must still open for a CMS user who signed in that way.
        $spec = Config::inst()->get(Injector::class, Security::class);
        $spec['class'] = ScopedSecurity::class;
        Injector::nest();
        try {
            Injector::inst()->load([Security::class => $spec]);
            $this->session()->set('BackURL', '/admin');
            $login = (string) $this->get('Security/login', null, ['User-Agent' => self::SAFARI_MAC])->getBody();
            $this->assertStringContainsString('MemberLoginForm_LoginForm', $login, 'admin-bound: the password form');
            $this->assertStringNotContainsString('Form_RequestForm', $login, 'admin-bound: no passwordless form');

            $this->logInFresh($this->member());
            $this->session()->set('BackURL', '/admin');
            $response = $this->get(self::BASE, null, ['User-Agent' => self::SAFARI_MAC]);
            $this->assertSame(200, $response->getStatusCode());
            $this->assertStringContainsString('data-passkey-register', (string) $response->getBody());
        } finally {
            Injector::unnest();
        }
    }

    public function testNoOfferOnPlainHttp(): void
    {
        // Browsers refuse passkeys on http other than localhost: no detour past the offer page there.
        Director::config()->set('alternate_base_url', 'http://plain.example.test/');
        $this->assertStringEndsNotWith('/passkey/setup', $this->linkLogin($this->member()));
    }

    public function testOfferComesBackOnceThePasskeyMadeHereIsGone(): void
    {
        $member = $this->member();
        $this->logInFresh($member);
        $passkey = $this->register();
        $this->signOut();
        $this->assertStringEndsNotWith('/passkey/setup', $this->linkLogin($member), 'this browser has a passkey: no offer');

        $passkey->delete();
        $this->signOut();
        $this->assertStringEndsWith('/passkey/setup', $this->linkLogin($member), 'its passkey is gone: offered again');
    }

    // -------------------------------------------------------- ceremony steps

    private function register(): Passkey
    {
        $options = json_decode((string) $this->postJson('register-options')->getBody(), true);
        $this->assertSame(self::RP_ID, $options['rp']['id']);
        $this->assertSame('required', $options['authenticatorSelection']['residentKey']);
        $this->userHandle = $this->fromBase64url($options['user']['id']);

        $response = $this->postJson('register', $this->attestation($options['challenge']));
        $this->assertSame(200, $response->getStatusCode(), (string) $response->getBody());

        $passkey = Passkey::get()->filter('CredentialIDHash', Passkey::hashCredentialID($this->credentialID))->first();
        $this->assertNotNull($passkey);
        return $passkey;
    }

    private function signIn(): HTTPResponse
    {
        $options = $this->options();
        return $this->postJson('login', $this->assertion($options['challenge']));
    }

    private function options(): array
    {
        $response = $this->postJson('options');
        $this->assertSame(200, $response->getStatusCode());
        $options = json_decode((string) $response->getBody(), true);
        $this->assertSame([], $options['allowCredentials'] ?? [], 'discoverable: no account named up front');
        return $options;
    }

    private function attestation(string $challenge): array
    {
        $details = openssl_pkey_get_details($this->key)['ec'];
        $coseKey = $this->cborMap([
            [$this->cborInt(1), $this->cborInt(2)],      // kty: EC2
            [$this->cborInt(3), $this->cborInt(-7)],     // alg: ES256
            [$this->cborInt(-1), $this->cborInt(1)],     // crv: P-256
            [$this->cborInt(-2), $this->cborBytes(str_pad($details['x'], 32, "\0", STR_PAD_LEFT))],
            [$this->cborInt(-3), $this->cborBytes(str_pad($details['y'], 32, "\0", STR_PAD_LEFT))],
        ]);
        $authData = hash('sha256', self::RP_ID, true)
            . chr(0x5D) // UP, UV, BE, BS, AT
            . pack('N', 0)
            . str_repeat("\0", 16) // AAGUID: unknown provider
            . pack('n', strlen($this->credentialID)) . $this->credentialID
            . $coseKey;
        $attestationObject = $this->cborMap([
            [$this->cborText('fmt'), $this->cborText('none')],
            [$this->cborText('attStmt'), $this->cborMap([])],
            [$this->cborText('authData'), $this->cborBytes($authData)],
        ]);

        return [
            'id' => $this->base64url($this->credentialID),
            'rawId' => $this->base64url($this->credentialID),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => $this->base64url($this->clientData('webauthn.create', $challenge, self::ORIGIN)),
                'attestationObject' => $this->base64url($attestationObject),
                'transports' => ['internal', 'hybrid'],
            ],
            'clientExtensionResults' => [],
        ];
    }

    private function assertion(string $challenge, string $origin = self::ORIGIN, int $flags = 0x1D): array
    {
        $this->signCount++;
        $authData = hash('sha256', self::RP_ID, true) . chr($flags) . pack('N', $this->signCount); // default: UP, UV, BE, BS
        $clientData = $this->clientData('webauthn.get', $challenge, $origin);
        openssl_sign($authData . hash('sha256', $clientData, true), $signature, $this->key, OPENSSL_ALGO_SHA256);

        return [
            'id' => $this->base64url($this->credentialID),
            'rawId' => $this->base64url($this->credentialID),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => $this->base64url($clientData),
                'authenticatorData' => $this->base64url($authData),
                'signature' => $this->base64url($signature),
                'userHandle' => $this->base64url($this->userHandle),
            ],
            'clientExtensionResults' => [],
        ];
    }

    private function clientData(string $type, string $challenge, string $origin): string
    {
        return json_encode(['type' => $type, 'challenge' => $challenge, 'origin' => $origin, 'crossOrigin' => false]);
    }

    // ----------------------------------------------------------------- util

    /** What the passkeys page hands to the browser's Signal API. */
    private function pageSignals(): array
    {
        $body = (string) $this->get(self::BASE, null, ['User-Agent' => self::SAFARI_MAC])->getBody();
        $this->assertSame(1, preg_match('/data-passkey-signals="([^"]*)"/', $body, $match));
        return json_decode(html_entity_decode($match[1], ENT_QUOTES), true);
    }

    private function member(): Member
    {
        $member = Member::create(['FirstName' => 'Pas', 'Email' => uniqid('pk') . '@example.test']);
        $member->write();
        return $member;
    }

    /** Logged in just now, as after an e-mail code: allowed to add a passkey. */
    private function logInFresh(Member $member): void
    {
        $this->session()->set('loggedInAs', $member->ID);
        $request = new HTTPRequest('GET', '/');
        $request->setSession($this->session());
        PasskeyService::singleton()->markFreshLogin($member, $request);
    }

    private function signOut(): void
    {
        $this->session()->clear('loggedInAs');
        $this->session()->clear('PasswordlessLogin.FreshLogin');
    }

    /** Log in with a login link (as LinkLoginTest) and return where the confirm step sends the member. */
    private function linkLogin(Member $member): string
    {
        $token = LoginToken::create();
        $token->Type = LoginToken::TYPE_LINK;
        $token->Email = $member->Email;
        $token->MemberID = $member->ID;
        $token->Selector = bin2hex(random_bytes(9));
        $token->SecretHash = password_hash('verifier', PASSWORD_DEFAULT);
        $token->ExpiresAt = date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() + 600);
        $token->write();

        $this->get('Security/login/passwordless/link?token=' . $token->Selector . '.verifier');
        $this->get('Security/login/passwordless/confirm');
        $response = $this->submitForm('Form_ConfirmForm', 'action_doConfirm');
        $this->assertSame((int) $member->ID, (int) $this->session()->get('loggedInAs'));
        return (string) $response->getHeader('Location');
    }

    /**
     * POST JSON as the passkeys.js does. Always the same User-Agent: Silverstripe
     * clears the session when it changes between requests.
     */
    private function postJson(string $action, array $body = []): HTTPResponse
    {
        return $this->post(
            self::BASE . $action,
            [],
            ['Content-Type' => 'application/json', 'User-Agent' => self::SAFARI_MAC],
            null,
            json_encode($body ?: new \stdClass())
        );
    }

    private function base64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private function fromBase64url(string $value): string
    {
        return base64_decode(strtr($value, '-_', '+/'));
    }

    private function cborHead(int $major, int $length): string
    {
        if ($length < 24) {
            return chr(($major << 5) | $length);
        }
        if ($length < 256) {
            return chr(($major << 5) | 24) . chr($length);
        }
        return chr(($major << 5) | 25) . pack('n', $length);
    }

    private function cborInt(int $value): string
    {
        return $value >= 0 ? $this->cborHead(0, $value) : $this->cborHead(1, -1 - $value);
    }

    private function cborBytes(string $bytes): string
    {
        return $this->cborHead(2, strlen($bytes)) . $bytes;
    }

    private function cborText(string $text): string
    {
        return $this->cborHead(3, strlen($text)) . $text;
    }

    private function cborMap(array $pairs): string
    {
        $out = $this->cborHead(5, count($pairs));
        foreach ($pairs as [$key, $value]) {
            $out .= $key . $value;
        }
        return $out;
    }
}

class DenyAllResolver implements OtpMemberResolver, TestOnly
{
    public function memberForEmail(string $email): ?Member
    {
        return null;
    }
}
