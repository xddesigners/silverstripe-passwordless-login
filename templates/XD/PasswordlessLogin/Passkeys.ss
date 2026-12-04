<div class="passwordless-login passwordless-login--passkeys">
    <div hidden data-passkey-signals="$Signals.ATT"></div>
    <% if $Notice %>
        <div class="alert alert-$Notice.Type passwordless-login__notice" role="status">$Notice.Text</div>
    <% end_if %>
    <p class="passwordless-login__intro">
        <%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.ManageIntro 'With a passkey you sign in with your fingerprint, face, PIN or device password instead of an e-mail code. Lost a device? Remove its passkey here; you can always still sign in with an e-mail code.' %>
    </p>
    <% if $Passkeys %>
        <ul class="passwordless-login__passkeys">
            <% loop $Passkeys %>
                <li class="passwordless-login__passkey-item">
                    <strong class="passwordless-login__passkey-name">$Name</strong>
                    <span class="passwordless-login__passkey-meta">
                        <%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.AddedOn 'Added {date}' date=$Created.Nice %><% if $LastUsedAt %>, <%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.LastUsedOn 'last used {date}' date=$LastUsedAt.Nice %><% end_if %><% if $BackedUp %>, <%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.Synced 'synced across your devices' %><% end_if %>
                    </span>
                    <form method="post" action="$RemoveURL.ATT" class="passwordless-login__passkey-remove">
                        <input type="hidden" name="SecurityID" value="$SecurityID.ATT">
                        <input type="hidden" name="ID" value="$ID">
                        <button type="submit" class="btn btn-link passwordless-login__link"><%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.Remove 'Remove' %></button>
                    </form>
                </li>
            <% end_loop %>
        </ul>
    <% else %>
        <p class="passwordless-login__passkeys-empty"><%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.None 'You have no passkeys yet.' %></p>
    <% end_if %>
    <% if $CanAdd %>
        $Register
    <% else %>
        <form method="post" action="$ConfirmURL.ATT" class="passwordless-login__passkey-confirm">
            <input type="hidden" name="SecurityID" value="$SecurityID.ATT">
            <p><%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.ConfirmIntro 'To add a passkey, first confirm it is you: we will e-mail you a code.' %></p>
            <button type="submit" class="btn btn-primary"><%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.ConfirmButton 'E-mail me a code' %></button>
        </form>
    <% end_if %>
</div>
