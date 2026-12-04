<?php

namespace XD\PasswordlessLogin\Resolver;

use SilverStripe\Core\Config\Configurable;
use SilverStripe\Security\Member;
use SilverStripe\Security\Permission;
use XD\PasswordlessLogin\Contract\OtpMemberResolver;

/**
 * Default resolver: log in an existing Member matched on Email. No account is
 * created. Projects that need just-in-time creation or extra rules provide their
 * own implementation via the Injector.
 */
class ExistingMemberResolver implements OtpMemberResolver
{
    use Configurable;

    /**
     * Also let members with CMS access sign in with only an e-mail code, link or passkey. Off: CMS users
     * keep their password (and any second factor), so access to their mailbox alone is not enough.
     */
    private static bool $allow_cms_users = false;

    public function memberForEmail(string $email): ?Member
    {
        $email = trim($email);
        if ($email === '') {
            return null;
        }
        // Case-insensitive: the service lowercases input, but stored addresses may
        // be mixed-case and the column collation is not guaranteed to fold case.
        $member = Member::get()->filter('Email:nocase', $email)->first();
        if ($member && !static::config()->get('allow_cms_users') && Permission::checkMember($member, 'CMS_ACCESS')) {
            return null;
        }
        return $member;
    }
}
