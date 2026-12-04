<?php

namespace XD\PasswordlessLogin\View;

use SilverStripe\Security\Security;
use SilverStripe\View\TemplateGlobalProvider;
use XD\PasswordlessLogin\Authenticator\PasswordlessLoginHandler;
use XD\PasswordlessLogin\Service\PasskeyService;

/**
 * $PasskeysLink in every template: the signed-in member's passkeys page, for the site's account menu.
 * Empty when passkeys are off, nobody is signed in, or this member may not sign in with a passkey,
 * so a theme can simply do:
 *
 *     <% if $PasskeysLink %><a href="$PasskeysLink">Passkeys</a><% end_if %>
 */
class PasskeyTemplateGlobals implements TemplateGlobalProvider
{
    public static function get_template_global_variables()
    {
        return [
            'PasskeysLink' => 'passkeysLink',
        ];
    }

    public static function passkeysLink(): string
    {
        $service = PasskeyService::singleton();
        $member = Security::getCurrentUser();
        if (!$service->isEnabled() || !$member || !$service->isEligible($member)) {
            return '';
        }
        return PasswordlessLoginHandler::passkeysLink();
    }
}
