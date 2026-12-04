<?php

namespace XD\PasswordlessLogin\Tests;

use SilverStripe\Core\Config\Config;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\Security\Member;
use XD\PasswordlessLogin\Authenticator\PasswordlessLoginHandler;

/**
 * The login pages as the module renders them by default (passwordless next to the password login).
 */
class LoginPageTest extends FunctionalTest
{
    protected $usesDatabase = true;

    public function testPasswordlessFormIsNamedNextToThePasswordLogin(): void
    {
        $this->logOut();
        $body = (string) $this->get('Security/login')->getBody();
        $name = _t('XD\PasswordlessLogin\Authenticator\PasswordlessLoginHandler.AuthenticatorName', 'Without a password');
        $this->assertStringContainsString('<a href="#Form_RequestForm_Tab">' . $name . '</a>', $body);
        $this->assertStringContainsString('<h3>' . $name . '</h3>', $body);
    }

    public function testCodeStepSignsInOnEnterAndLoadsTheStylesheet(): void
    {
        $this->logOut();
        $member = Member::create(['FirstName' => 'Cody', 'Email' => 'code-step@example.test']);
        $member->write();
        $this->get('Security/login/passwordless');
        $this->submitForm('Form_RequestForm', 'action_doRequest', ['Email' => $member->Email]);

        $body = (string) $this->get('Security/login/passwordless/verify')->getBody();
        $signIn = strpos($body, 'name="action_doVerify"');
        $resend = strpos($body, 'name="action_doResend"');
        $this->assertNotFalse($signIn);
        $this->assertNotFalse($resend);
        $this->assertLessThan($resend, $signIn, 'Sign in comes first in the HTML, so Enter signs in');
        $this->assertStringContainsString('client/css/passwordless-login.css', $body);
    }

    public function testCodeBoxesAreOptIn(): void
    {
        $body = $this->codeStep('boxes-off@example.test');
        $this->assertStringNotContainsString('data-code-boxes', $body, 'off by default');
        $this->assertStringNotContainsString('client/js/code-boxes.js', $body);

        Config::modify()->set(PasswordlessLoginHandler::class, 'code_boxes', true);
        $body = $this->codeStep('boxes-on@example.test');
        $this->assertMatchesRegularExpression('/<input[^>]+name="Code"[^>]+data-code-boxes="6"/', $body);
        $this->assertStringContainsString('maxlength="6"', $body);
        $this->assertStringContainsString('client/js/code-boxes.js', $body);
    }

    /** The code step's HTML, after asking a code for a (new) member. */
    private function codeStep(string $email): string
    {
        $this->logOut();
        Member::create(['FirstName' => 'Box', 'Email' => $email])->write();
        $this->get('Security/login/passwordless');
        $this->submitForm('Form_RequestForm', 'action_doRequest', ['Email' => $email]);
        return (string) $this->get('Security/login/passwordless/verify')->getBody();
    }
}
