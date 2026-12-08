<?php

namespace XD\PasswordlessLogin\Tests;

use ReflectionMethod;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\Middleware\AllowedHostsMiddleware;
use SilverStripe\Control\Session;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use XD\PasswordlessLogin\Model\LoginToken;
use XD\PasswordlessLogin\Resolver\ExistingMemberResolver;
use XD\PasswordlessLogin\Service\OtpService;
use XD\PasswordlessLogin\Support\LoginMessage;

/**
 * The limits around codes and links: guessing, single use, who may sign in, and where links point.
 */
class SecurityHardeningTest extends SapphireTest
{
    protected $usesDatabase = true;

    private Session $session;

    private string $baseURLEnv = '';

    protected function setUp(): void
    {
        parent::setUp();
        OtpService::config()->set('request_cooldown_seconds', 0);
        OtpService::config()->set('ip_max_requests', 0);
        $this->session = new Session([]);
        $this->baseURLEnv = (string) Environment::getEnv('SS_BASE_URL');
    }

    protected function tearDown(): void
    {
        Environment::setEnv('SS_BASE_URL', $this->baseURLEnv);
        Injector::inst()->get(AllowedHostsMiddleware::class)->setAllowedHosts([]);
        parent::tearDown();
    }

    public function testWrongCodesInARowPauseCodeLogin(): void
    {
        OtpService::config()->set('max_attempts', 3);
        OtpService::config()->set('max_failed_attempts', 6);
        $member = $this->member();

        foreach ([1, 2] as $round) {
            $this->sendCode($member);
            foreach ([1, 2, 3] as $try) {
                $this->assertNull($this->service()->verifyCode($member->Email, '000000', $this->request()));
            }
        }
        $this->assertTrue($this->service()->isCodeLoginPaused($member->Email));

        $this->clearEmails();
        $this->service()->requestCode($member->Email, $this->request());
        $this->assertNull($this->findEmail($member->Email), 'paused: no new code is sent');
    }

    public function testASuccessfulCodeLoginResetsTheCount(): void
    {
        OtpService::config()->set('max_attempts', 3);
        OtpService::config()->set('max_failed_attempts', 4);
        $member = $this->member();

        $this->sendCode($member);
        foreach ([1, 2, 3] as $try) {
            $this->service()->verifyCode($member->Email, '000000', $this->request());
        }
        $code = $this->sendCode($member);
        $this->assertNotNull($this->service()->verifyCode($member->Email, $code, $this->request()));

        $this->sendCode($member);
        foreach ([1, 2, 3] as $try) {
            $this->service()->verifyCode($member->Email, '000000', $this->request());
        }
        $this->assertFalse($this->service()->isCodeLoginPaused($member->Email), '3 wrong since the last success');
    }

    public function testACodeTakesAtMostMaxAttempts(): void
    {
        OtpService::config()->set('max_attempts', 2);
        $member = $this->member();
        $code = $this->sendCode($member);

        $this->assertNull($this->service()->verifyCode($member->Email, '000000', $this->request()));
        $this->assertNull($this->service()->verifyCode($member->Email, '000001', $this->request()));
        $this->assertNull($this->service()->verifyCode($member->Email, $code, $this->request()), 'used up');
    }

    public function testACodeSignsInOnce(): void
    {
        $member = $this->member();
        $code = $this->sendCode($member);

        $this->assertSame((int) $member->ID, (int) $this->service()->verifyCode($member->Email, $code, $this->request())?->ID);
        $this->assertNull($this->service()->verifyCode($member->Email, $code, $this->request()));
    }

    public function testACodeOnlyWorksInTheBrowserThatAskedForIt(): void
    {
        $member = $this->member();
        $code = $this->sendCode($member);

        $other = new HTTPRequest('POST', '/');
        $other->setSession(new Session([]));
        $other->setIP('127.0.0.1');
        $this->assertNull($this->service()->verifyCode($member->Email, $code, $other));
    }

    public function testAnotherBrowserAskingForACodeDoesNotKillYours(): void
    {
        $member = $this->member();
        $code = $this->sendCode($member);

        $elsewhere = new HTTPRequest('POST', '/');
        $elsewhere->setSession(new Session([]));
        $elsewhere->setIP('127.0.0.2');
        $this->service()->requestCode($member->Email, $elsewhere);

        $this->assertNotNull($this->service()->verifyCode($member->Email, $code, $this->request()));
    }

    public function testAMemberWhoMayNoLongerSignInGetsNoLoginFromAValidCode(): void
    {
        $member = $this->member();
        $code = $this->sendCode($member);
        $member->LockedOutUntil = date('Y-m-d H:i:s', time() + 3600);
        $member->write();

        $this->assertNull($this->service()->verifyCode($member->Email, $code, $this->request()));
    }

    public function testCmsUsersKeepTheirPasswordByDefault(): void
    {
        $editor = $this->createMemberWithPermission('CMS_ACCESS_CMSMain');
        $resolver = new ExistingMemberResolver();
        $this->assertNull($resolver->memberForEmail($editor->Email));

        ExistingMemberResolver::config()->set('allow_cms_users', true);
        $this->assertSame((int) $editor->ID, (int) $resolver->memberForEmail($editor->Email)?->ID);
    }

    public function testLinksUseTheTrustedBaseURLNotTheHostHeader(): void
    {
        OtpService::config()->set('link_base_url', 'https://trusted.example.test');
        $member = $this->member();
        $request = $this->request();
        $request->addHeader('Host', 'attacker.example');

        $this->service()->requestLink($member->Email, $request);
        $mail = $this->findEmail($member->Email);
        $this->assertNotNull($mail);
        $this->assertStringContainsString('https://trusted.example.test/', $mail['HtmlContent']);
        $this->assertStringNotContainsString('attacker.example', $mail['HtmlContent']);
    }

    public function testNoLinksWithoutATrustedBaseURL(): void
    {
        OtpService::config()->set('link_base_url', null);
        Director::config()->set('alternate_base_url', null);
        Environment::setEnv('SS_BASE_URL', '');
        Injector::inst()->get(AllowedHostsMiddleware::class)->setAllowedHosts([]);
        $this->assertFalse($this->service()->isMethodEnabled(LoginMessage::TYPE_LINK), 'the Host header is all there is');

        $member = $this->member();
        $this->service()->requestLink($member->Email, $this->request());
        $this->assertNull($this->findEmail($member->Email));

        Injector::inst()->get(AllowedHostsMiddleware::class)->setAllowedHosts(['www.example.test']);
        $this->assertTrue($this->service()->isMethodEnabled(LoginMessage::TYPE_LINK), 'SS_ALLOWED_HOSTS vouches for the host');
    }

    public function testAnAddressGetsAtMostEmailMaxRequestsPerWindow(): void
    {
        OtpService::config()->set('email_max_requests', 3);
        DBDatetime::set_mock_now('2026-01-01 12:00:00');
        $member = $this->member();

        foreach ([1, 2, 3] as $i) {
            $this->sendCode($member);
        }
        $this->clearEmails();
        $this->service()->requestCode($member->Email, $this->request());
        $this->assertNull($this->findEmail($member->Email), 'over the cap: nothing is sent');

        DBDatetime::set_mock_now('2026-01-01 13:00:01');
        $this->sendCode($member);
    }

    public function testCodesAndLinksShareTheCapPerAddress(): void
    {
        OtpService::config()->set('email_max_requests', 2);
        OtpService::config()->set('link_base_url', 'https://trusted.example.test');
        $member = $this->member();

        $this->service()->requestLink($member->Email, $this->request());
        $this->assertNotNull($this->findEmail($member->Email));
        $this->sendCode($member);

        $this->clearEmails();
        $this->service()->requestLink($member->Email, $this->request());
        $this->service()->requestCode($member->Email, $this->request());
        $this->assertNull($this->findEmail($member->Email), 'links and codes count together');
    }

    public function testTheCapPerAddressCanBeTurnedOff(): void
    {
        OtpService::config()->set('email_max_requests', 0);
        $member = $this->member();
        foreach (range(1, 8) as $i) {
            $this->sendCode($member);
        }
    }

    public function testPurgeKeepsTokensTheCapStillCounts(): void
    {
        DBDatetime::set_mock_now('2026-01-01 12:00:00');
        $member = $this->member();
        $this->sendCode($member);
        DBDatetime::set_mock_now('2026-01-01 12:30:00');
        $this->sendCode($member); // consumes the first code (same browser)

        $this->service()->purgeStale();
        $this->assertSame(2, LoginToken::get()->filter('Email', strtolower($member->Email))->count(), 'both within the hour');

        DBDatetime::set_mock_now('2026-01-01 13:15:00');
        $this->service()->purgeStale();
        $this->assertSame(
            1,
            LoginToken::get()->filter('Email', strtolower($member->Email))->count(),
            'the consumed code from over an hour ago goes; the newer one is younger than the window'
        );
    }

    public function testTheIpLimitCountsIpv6PerNetwork(): void
    {
        $address = new ReflectionMethod(OtpService::class, 'rateLimitAddress');
        $service = $this->service();
        $this->assertSame(
            $address->invoke($service, '2001:db8:1:2:aaaa::1'),
            $address->invoke($service, '2001:db8:1:2:ffff:1:2:3'),
            'same /64'
        );
        $this->assertNotSame($address->invoke($service, '2001:db8:1:2::1'), $address->invoke($service, '2001:db8:1:3::1'));
        $this->assertSame('192.0.2.1', $address->invoke($service, '::ffff:192.0.2.1'));
        $this->assertSame('192.0.2.1', $address->invoke($service, '192.0.2.1'));
    }

    // ----------------------------------------------------------------- util

    private function service(): OtpService
    {
        return OtpService::singleton();
    }

    private function request(): HTTPRequest
    {
        $request = new HTTPRequest('POST', '/');
        $request->setSession($this->session);
        $request->setIP('127.0.0.1');
        return $request;
    }

    private function member(): Member
    {
        $member = Member::create(['FirstName' => 'Sec', 'Email' => uniqid('sec') . '@example.test']);
        $member->write();
        return $member;
    }

    /** Request a code in this test's browser session and read it from the e-mail. */
    private function sendCode(Member $member): string
    {
        $this->clearEmails();
        $this->service()->requestCode($member->Email, $this->request());
        $mail = $this->findEmail($member->Email);
        $this->assertNotNull($mail, 'a code was e-mailed');
        $this->assertSame(1, preg_match('/\b(\d{6})\b/', strip_tags((string) $mail['HtmlContent']), $match));
        return $match[1];
    }
}
