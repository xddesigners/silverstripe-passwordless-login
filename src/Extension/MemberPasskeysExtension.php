<?php

namespace XD\PasswordlessLogin\Extension;

use SilverStripe\Core\Convert;
use SilverStripe\Core\Extension;
use SilverStripe\Forms\FieldList;
use SilverStripe\Forms\GridField\GridField;
use SilverStripe\Forms\GridField\GridFieldConfig_RecordViewer;
use SilverStripe\Forms\GridField\GridFieldDeleteAction;
use SilverStripe\Forms\GridField\GridFieldViewButton;
use SilverStripe\Forms\LiteralField;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;
use XD\PasswordlessLogin\Model\Passkey;
use XD\PasswordlessLogin\Service\PasskeyService;
use XD\PasswordlessLogin\View\PasskeyTemplateGlobals;

/**
 * Gives Member its passkeys, deletes them with the member, and lets an admin see
 * and revoke them in the CMS (e.g. for a lost phone).
 *
 * @method \SilverStripe\ORM\HasManyList<Passkey> Passkeys()
 * @extends Extension<Member>
 */
class MemberPasskeysExtension extends Extension
{
    private static $has_many = [
        'Passkeys' => Passkey::class,
    ];

    private static $cascade_deletes = [
        'Passkeys',
    ];

    protected function updateCMSFields(FieldList $fields): void
    {
        $fields->removeByName('Passkeys');

        $member = $this->getOwner();
        if (!$member->isInDB()) {
            return;
        }
        $hasPasskeys = $member->Passkeys()->exists();
        if (!$hasPasskeys && !PasskeyService::singleton()->isEnabled()) {
            return;
        }

        $config = GridFieldConfig_RecordViewer::create();
        $config->removeComponentsByType(GridFieldViewButton::class);
        $config->addComponent(GridFieldDeleteAction::create());

        $tab = _t(__CLASS__ . '.Tab', 'Passkeys');
        $fields->addFieldsToTab('Root.' . $tab, [
            LiteralField::create(
                'PasskeysIntro',
                '<p class="message notice">' . _t(
                    __CLASS__ . '.Intro',
                    'Passkeys this member signs in with. Delete one when a device is lost; the member can still sign in with an e-mail code.'
                ) . '</p>'
            ),
            GridField::create('Passkeys', $tab, $member->Passkeys(), $config),
        ]);

        // Your own profile: a passkey can only be made in the browser, on the passkeys page.
        $current = Security::getCurrentUser();
        $link = PasskeyTemplateGlobals::passkeysLink();
        if ($current && (int) $current->ID === (int) $member->ID && $link !== '') {
            $fields->addFieldToTab('Root.' . $tab, LiteralField::create(
                'PasskeysAdd',
                '<p><a href="' . Convert::raw2att($link) . '" target="_blank" rel="noopener" class="btn btn-outline-primary">'
                . Convert::raw2xml(_t(__CLASS__ . '.Add', 'Add a passkey on this device'))
                . '</a></p>'
            ));
        }
        $fields->fieldByName('Root.' . $tab)?->setTitle($tab);
    }
}
