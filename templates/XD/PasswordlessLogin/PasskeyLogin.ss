<div class="passwordless-login__passkey" data-passkey-login data-options-url="$OptionsURL.ATT" data-login-url="$LoginURL.ATT" data-security-id="$SecurityID.ATT" hidden>
    <button type="button" class="btn btn-link passwordless-login__link passwordless-login__passkey-button" data-passkey-button>
        <%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.SignInWithPasskey 'Sign in with a passkey' %>
    </button>
    <p class="passwordless-login__passkey-status" data-passkey-status role="status" aria-live="polite"></p>
    <span hidden data-passkey-msg="failed"><%t XD\PasswordlessLogin\Authenticator\PasskeyHandler.LoginFailed 'Signing in with this passkey did not work. Try again, or use an e-mail code.' %></span>
</div>
