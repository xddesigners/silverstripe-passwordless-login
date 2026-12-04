<div class="passwordless-login__passkey-register" data-passkey-register data-options-url="$OptionsURL.ATT" data-register-url="$RegisterURL.ATT" data-security-id="$SecurityID.ATT"<% if $SkipURL %> data-skip-url="$SkipURL.ATT"<% end_if %>>
    <div class="passwordless-login__actions">
        <button type="button" class="btn btn-primary passwordless-login__passkey-button" data-passkey-button hidden>$ButtonLabel</button>
        <% if $SkipURL %>
            <a href="$SkipURL.ATT" class="btn btn-link passwordless-login__link"><%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.NotNow 'Not now' %></a>
        <% end_if %>
    </div>
    <p class="passwordless-login__passkey-status" data-passkey-status role="status" aria-live="polite"></p>
    <p class="passwordless-login__passkey-unsupported" data-passkey-unsupported hidden>
        <%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.Unsupported 'This browser cannot create passkeys. You can keep signing in with an e-mail code.' %>
    </p>
    <span hidden data-passkey-msg="failed"><%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.RegisterFailed 'The passkey could not be added. Please try again.' %></span>
    <span hidden data-passkey-msg="exists"><%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.Exists 'This device already has a passkey for your account.' %></span>
</div>
