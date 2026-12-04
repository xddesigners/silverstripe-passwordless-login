<?php

namespace XD\PasswordlessLogin\Authenticator;

use RuntimeException;
use SilverStripe\Control\Controller;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\RequestHandler;
use SilverStripe\Model\ArrayData;
use SilverStripe\Model\List\ArrayList;
use SilverStripe\ORM\FieldType\DBField;
use SilverStripe\ORM\FieldType\DBHTMLText;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;
use SilverStripe\Security\SecurityToken;
use SilverStripe\View\Requirements;
use XD\PasswordlessLogin\Model\Passkey;
use XD\PasswordlessLogin\Service\PasskeyService;

/**
 * Passkey endpoints and pages, under <login url>/<authenticator>/passkey:
 *
 *  POST options, login                    sign in with a passkey (JSON, used by passkeys.js)
 *  GET  setup, skip                       offer to add a passkey right after an e-mail login
 *  GET  (index)                           the member's passkeys: list, add, remove
 *  POST register-options, register        add a passkey (JSON; needs a fresh login)
 *  POST remove                            remove one of the member's passkeys
 *  POST confirm                           confirm by e-mail code before adding a passkey
 *
 * Pages render through Security's login page, like the code and link steps.
 *
 * The sign-in response and the setup and passkeys pages also say which passkeys this site
 * still accepts, and a failed sign-in says when the passkey is unknown here; passkeys.js
 * passes that on to the browser (WebAuthn Signal API) so it stops offering removed passkeys.
 */
class PasskeyHandler extends RequestHandler
{
    private const S_NOTICE = 'PasswordlessLogin.PasskeyNotice';

    /** User handles of passkeys removed on the passkeys page, until the next page has told the browser. */
    private const S_REMOVED = 'PasswordlessLogin.PasskeyRemovedHandles';

    private static $url_handlers = [
        'options' => 'options',
        'login' => 'login',
        'setup' => 'setup',
        'skip' => 'skip',
        'register-options' => 'registerOptions',
        'register' => 'register',
        'remove' => 'remove',
        'confirm' => 'confirm',
        '' => 'index',
    ];

    private static $allowed_actions = [
        'options',
        'login',
        'setup',
        'skip',
        'registerOptions',
        'register',
        'remove',
        'confirm',
        'index',
    ];

    protected string $link;

    protected PasswordlessLoginHandler $loginHandler;

    public function __construct(string $link, PasswordlessLoginHandler $loginHandler)
    {
        $this->link = $link;
        $this->loginHandler = $loginHandler;
        parent::__construct();
    }

    public function Link($action = null)
    {
        $link = Controller::join_links($this->link, $action);
        $this->extend('updateLink', $link, $action);
        return $link;
    }

    private function service(): PasskeyService
    {
        return PasskeyService::singleton();
    }

    /** The login-page widget: a "Sign in with a passkey" button plus autofill. Empty when passkeys are off. */
    public static function loginWidget(string $link): string
    {
        if (!PasskeyService::singleton()->isEnabled()) {
            return '';
        }
        static::requireAssets();
        return (string) ArrayData::create([
            'OptionsURL' => Controller::join_links($link, 'options'),
            'LoginURL' => Controller::join_links($link, 'login'),
            'SecurityID' => SecurityToken::inst()->getValue(),
        ])->renderWith('XD\\PasswordlessLogin\\PasskeyLogin');
    }

    private static function requireAssets(): void
    {
        Requirements::javascript('xddesigners/silverstripe-passwordless-login:client/js/passkeys.js', ['defer' => true]);
        Requirements::css(PasswordlessLoginHandler::CSS);
    }

    // ------------------------------------------------------------ sign in

    public function options(HTTPRequest $request): HTTPResponse
    {
        if ($error = $this->rejectJson($request)) {
            return $error;
        }
        return $this->json($this->service()->requestOptionsJson($request));
    }

    public function login(HTTPRequest $request): HTTPResponse
    {
        if ($error = $this->rejectJson($request)) {
            return $error;
        }
        $unknownID = null;
        $member = $this->service()->authenticate((string) $request->getBody(), $request, $unknownID);
        if (!$member) {
            $body = [
                'error' => _t(__CLASS__ . '.LoginFailed', 'Signing in with this passkey did not work. Try again, or use an e-mail code.'),
            ];
            if ($unknownID !== null) {
                // This site no longer knows the passkey (removed here): the browser can stop offering it.
                $body['unknownCredential'] = ['rpId' => $this->service()->rpId(), 'credentialId' => $unknownID];
            }
            return $this->json($body, 400);
        }
        $this->loginHandler->logInMember($member);
        return $this->json([
            'redirect' => $this->loginHandler->takeAfterLoginURL(),
            'signals' => $this->service()->acceptedCredentials($member),
        ]);
    }

    // ------------------------------------------- offer after an e-mail login

    public function setup(HTTPRequest $request)
    {
        if (!Security::getCurrentUser()) {
            return $this->redirect(Security::login_url());
        }
        if (!$this->service()->isEnabled()) {
            return $this->redirect($this->loginHandler->takeAfterLoginURL());
        }
        return $this->page(
            _t(__CLASS__ . '.SetupTitle', 'Sign in faster next time'),
            'XD\\PasswordlessLogin\\PasskeySetup',
            [
                'Register' => $this->registerWidget('setup'),
                'Signals' => $this->signalsJson(Security::getCurrentUser(), $request),
            ]
        );
    }

    public function skip(HTTPRequest $request): HTTPResponse
    {
        $this->service()->snoozeOffer();
        return $this->redirect($this->loginHandler->takeAfterLoginURL());
    }

    // -------------------------------------------------------------- manage

    public function index(HTTPRequest $request)
    {
        if (!$this->service()->isEnabled()) {
            return $this->httpError(404);
        }
        $member = Security::getCurrentUser();
        if (!$member) {
            return $this->redirect(Controller::join_links(Security::login_url(), '?BackURL=' . urlencode($this->Link())));
        }

        $token = SecurityToken::inst()->getValue();
        $passkeys = ArrayList::create();
        foreach ($member->Passkeys() as $passkey) {
            $passkeys->push(ArrayData::create([
                'ID' => $passkey->ID,
                'Name' => $passkey->Name,
                'Created' => $passkey->dbObject('Created'),
                'LastUsedAt' => $passkey->LastUsedAt ? $passkey->dbObject('LastUsedAt') : null,
                'BackedUp' => (bool) $passkey->BackedUp,
                'RemoveURL' => $this->Link('remove'),
                'SecurityID' => $token,
            ]));
        }

        $notice = $request->getSession()->get(self::S_NOTICE);
        $request->getSession()->clear(self::S_NOTICE);

        return $this->page(
            _t(__CLASS__ . '.ManageTitle', 'Your passkeys'),
            'XD\\PasswordlessLogin\\Passkeys',
            [
                'Passkeys' => $passkeys,
                'Notice' => is_array($notice) ? ArrayData::create($notice) : null,
                'CanAdd' => $this->service()->hasFreshLogin($member, $request),
                'Register' => $this->registerWidget('manage'),
                'RemoveURL' => $this->Link('remove'),
                'ConfirmURL' => $this->Link('confirm'),
                'SecurityID' => $token,
                'Signals' => $this->signalsJson($member, $request),
            ]
        );
    }

    public function registerOptions(HTTPRequest $request): HTTPResponse
    {
        $member = $this->registeringMember($request);
        if ($member instanceof HTTPResponse) {
            return $member;
        }
        return $this->json($this->service()->creationOptionsJson($member, $request));
    }

    public function register(HTTPRequest $request): HTTPResponse
    {
        $member = $this->registeringMember($request);
        if ($member instanceof HTTPResponse) {
            return $member;
        }

        try {
            $passkey = $this->service()->register($member, (string) $request->getBody(), $request);
        } catch (RuntimeException $e) {
            return $this->jsonError(
                _t(__CLASS__ . '.RegisterFailed', 'The passkey could not be added. Please try again.'),
                400
            );
        }

        // Added a passkey here: no need to offer one in this browser while it exists.
        $this->service()->rememberPasskeyMadeHere($passkey);

        if ($request->getVar('context') === 'setup') {
            return $this->json(['redirect' => $this->loginHandler->takeAfterLoginURL()]);
        }
        $this->flashNotice(_t(__CLASS__ . '.Added', 'Your passkey has been added.'), 'good');
        return $this->json(['redirect' => $this->Link()]);
    }

    public function remove(HTTPRequest $request): HTTPResponse
    {
        $member = Security::getCurrentUser();
        if (!$request->isPOST() || !$member || !SecurityToken::inst()->checkRequest($request)) {
            return $this->redirect($this->Link());
        }
        $passkey = Passkey::get()->filter([
            'ID' => (int) $request->postVar('ID'),
            'MemberID' => $member->ID,
        ])->first();
        if ($passkey) {
            $session = $request->getSession();
            $removed = (array) ($session->get(self::S_REMOVED) ?: []);
            $removed[] = (string) $passkey->UserHandle;
            $session->set(self::S_REMOVED, array_values(array_unique($removed)));
            $passkey->delete();
            $this->flashNotice(_t(__CLASS__ . '.Removed', 'The passkey has been removed.'), 'good');
        }
        return $this->redirect($this->Link());
    }

    /** Adding a passkey needs a recent sign-in: confirm by e-mail first, then come back here. */
    public function confirm(HTTPRequest $request): HTTPResponse
    {
        $member = Security::getCurrentUser();
        if (!$request->isPOST() || !$member || !SecurityToken::inst()->checkRequest($request)) {
            return $this->redirect($this->Link());
        }
        return $this->redirect($this->loginHandler->startReverify($member, $this->Link()));
    }

    // ----------------------------------------------------------------- util

    /** The register button block; context 'setup' (after login) or 'manage'. */
    private function registerWidget(string $context): DBHTMLText
    {
        static::requireAssets();
        return ArrayData::create([
            'OptionsURL' => $this->Link('register-options'),
            'RegisterURL' => Controller::join_links($this->Link('register'), '?context=' . $context),
            'SkipURL' => $context === 'setup' ? $this->Link('skip') : null,
            'ButtonLabel' => $context === 'setup'
                ? _t(__CLASS__ . '.Create', 'Create a passkey')
                : _t(__CLASS__ . '.CreateNew', 'Create new passkey'),
            'SecurityID' => SecurityToken::inst()->getValue(),
        ])->renderWith('XD\\PasswordlessLogin\\PasskeyRegister');
    }

    /**
     * The member's accepted passkeys for the page's script to pass to the browser (WebAuthn
     * Signal API), including handles of passkeys just removed here. JSON, for a data attribute.
     */
    private function signalsJson(Member $member, HTTPRequest $request): string
    {
        $session = $request->getSession();
        $removed = (array) ($session->get(self::S_REMOVED) ?: []);
        $session->clear(self::S_REMOVED);
        return json_encode(
            $this->service()->acceptedCredentials($member, $removed),
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
        );
    }

    /** The logged-in, recently signed-in member, or an error response. */
    private function registeringMember(HTTPRequest $request): Member|HTTPResponse
    {
        if ($error = $this->rejectJson($request)) {
            return $error;
        }
        $member = Security::getCurrentUser();
        if (!$member) {
            return $this->jsonError(_t(__CLASS__ . '.NotLoggedIn', 'Please sign in first.'), 403);
        }
        if (!$this->service()->hasFreshLogin($member, $request)) {
            return $this->jsonError(
                _t(__CLASS__ . '.NotFresh', 'To add a passkey, first confirm it is you with an e-mail code.'),
                403
            );
        }
        if (!$this->service()->isEligible($member)) {
            return $this->jsonError(_t(__CLASS__ . '.NotAllowed', 'Passkeys are not available for this account.'), 403);
        }
        return $member;
    }

    /** Shared guard for the JSON endpoints: feature on, POST, valid CSRF token. */
    private function rejectJson(HTTPRequest $request): ?HTTPResponse
    {
        if (!$this->service()->isEnabled()) {
            return $this->jsonError('Not found', 404);
        }
        if (!$request->isPOST()) {
            return $this->jsonError('Method not allowed', 405);
        }
        if (!SecurityToken::inst()->checkRequest($request)) {
            return $this->jsonError(_t(__CLASS__ . '.Expired', 'Your session has expired. Reload the page and try again.'), 400);
        }
        return null;
    }

    private function page(string $title, string $template, array $data): array
    {
        $html = $this->customise($data)->renderWith($template);
        return [
            'Title' => $title,
            'Form' => DBField::create_field('HTMLFragment', (string) $html),
        ];
    }

    private function flashNotice(string $text, string $type): void
    {
        $this->getRequest()->getSession()->set(self::S_NOTICE, ['Text' => $text, 'Type' => $type]);
    }

    private function json(array|string $data, int $status = 200): HTTPResponse
    {
        $body = is_string($data) ? $data : json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        return HTTPResponse::create($body, $status)
            ->addHeader('Content-Type', 'application/json; charset=utf-8')
            ->addHeader('Cache-Control', 'no-store');
    }

    private function jsonError(string $message, int $status): HTTPResponse
    {
        return $this->json(['error' => $message], $status);
    }
}
