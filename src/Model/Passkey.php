<?php

namespace XD\PasswordlessLogin\Model;

use SilverStripe\ORM\DataObject;
use SilverStripe\Security\Member;
use SilverStripe\Security\Permission;
use SilverStripe\Security\Security;

/**
 * A passkey (WebAuthn discoverable credential) a member registered to sign in
 * without an e-mail code.
 *
 * Only public data is stored: the credential's public key and metadata, as the
 * WebAuthn library's CredentialRecord serialised to JSON in Record. Lookups go
 * through CredentialIDHash (sha256 of the raw credential ID): credential IDs
 * can be up to 1023 bytes, too long to index directly.
 *
 * @property string $Name             label shown to the member, e.g. "iCloud Keychain"
 * @property string $CredentialIDHash sha256 hex of the raw credential ID
 * @property string $UserHandle       base64url WebAuthn user handle (the same for all of a member's passkeys)
 * @property string $Record           JSON of the webauthn-lib CredentialRecord
 * @property string $AAGUID           authenticator model, identifies the passkey provider
 * @property bool   $BackedUp         synced to a cloud account (survives a lost device)
 * @property string $LastUsedAt
 * @property int    $MemberID
 * @method Member Member()
 */
class Passkey extends DataObject
{
    private static $table_name = 'PasswordlessLogin_Passkey';

    private static $singular_name = 'Passkey';

    private static $plural_name = 'Passkeys';

    private static $db = [
        'Name' => 'Varchar(100)',
        'CredentialIDHash' => 'Varchar(64)',
        'UserHandle' => 'Varchar(100)',
        'Record' => 'Text',
        'AAGUID' => 'Varchar(36)',
        'BackedUp' => 'Boolean',
        'LastUsedAt' => 'Datetime',
    ];

    private static $has_one = [
        'Member' => Member::class,
    ];

    private static $indexes = [
        'CredentialIDHash' => [
            'type' => 'unique',
            'columns' => ['CredentialIDHash'],
        ],
    ];

    private static $default_sort = 'Created DESC';

    private static $summary_fields = [
        'Name' => 'Name',
        'Created.Nice' => 'Added',
        'LastUsedAt.Nice' => 'Last used',
        'BackedUp.Nice' => 'Synced',
    ];

    public function fieldLabels($includerelations = true)
    {
        $labels = parent::fieldLabels($includerelations);
        $labels['Name'] = _t(__CLASS__ . '.Name', 'Name');
        $labels['Created.Nice'] = _t(__CLASS__ . '.Added', 'Added');
        $labels['LastUsedAt'] = $labels['LastUsedAt.Nice'] = _t(__CLASS__ . '.LastUsed', 'Last used');
        $labels['BackedUp'] = $labels['BackedUp.Nice'] = _t(__CLASS__ . '.Synced', 'Synced');
        return $labels;
    }

    public static function hashCredentialID(string $rawCredentialID): string
    {
        return hash('sha256', $rawCredentialID);
    }

    private function isOwnerOrAdmin($member): bool
    {
        $member = $member ?: Security::getCurrentUser();
        if (!$member) {
            return false;
        }
        return (int) $member->ID === (int) $this->MemberID
            || Permission::checkMember($member, 'CMS_ACCESS_SecurityAdmin');
    }

    public function canView($member = null)
    {
        return $this->isOwnerOrAdmin($member);
    }

    /** The public key and metadata come from the authenticator; nothing is editable. */
    public function canEdit($member = null)
    {
        return false;
    }

    /** Only the registration ceremony creates passkeys. */
    public function canCreate($member = null, $context = [])
    {
        return false;
    }

    public function canDelete($member = null)
    {
        return $this->isOwnerOrAdmin($member);
    }
}
