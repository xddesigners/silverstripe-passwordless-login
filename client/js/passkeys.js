/**
 * Passkeys for xddesigners/silverstripe-passwordless-login.
 *
 *  [data-passkey-login]     login page: "Sign in with a passkey" button, plus the
 *                           browser's passkey autofill on the e-mail field
 *  [data-passkey-register]  add a passkey (after login, or on the passkeys page)
 *  [data-passkey-signals]   tell the browser which passkeys the site still accepts
 *
 * The browser's passkey manager is kept in step with the site through the WebAuthn
 * Signal API: a passkey the site no longer knows (removed on the passkeys page, or in
 * the CMS) is dropped from the browser's list instead of being offered again. Browsers
 * without the Signal API simply skip that part.
 *
 * No dependencies. Options and results travel as WebAuthn JSON (base64url);
 * the native JSON helpers are used where the browser has them.
 */
(function () {
  'use strict';

  var supported = !!(window.PublicKeyCredential && navigator.credentials && window.fetch);

  // ------------------------------------------------------------ helpers

  function toBase64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = '';
    for (var i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function fromBase64url(value) {
    var base64 = value.replace(/-/g, '+').replace(/_/g, '/');
    while (base64.length % 4) {
      base64 += '=';
    }
    var binary = atob(base64);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function descriptors(list) {
    return (list || []).map(function (descriptor) {
      return Object.assign({}, descriptor, { id: fromBase64url(descriptor.id) });
    });
  }

  function creationOptions(json) {
    if (typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function') {
      return PublicKeyCredential.parseCreationOptionsFromJSON(json);
    }
    return Object.assign({}, json, {
      challenge: fromBase64url(json.challenge),
      user: Object.assign({}, json.user, { id: fromBase64url(json.user.id) }),
      excludeCredentials: descriptors(json.excludeCredentials)
    });
  }

  function requestOptions(json) {
    if (typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function') {
      return PublicKeyCredential.parseRequestOptionsFromJSON(json);
    }
    return Object.assign({}, json, {
      challenge: fromBase64url(json.challenge),
      allowCredentials: descriptors(json.allowCredentials)
    });
  }

  function credentialJSON(credential) {
    if (typeof credential.toJSON === 'function') {
      try {
        return credential.toJSON();
      } catch (e) {
        // Some password-manager extensions break toJSON(); build it by hand.
      }
    }
    var response = credential.response;
    var json = {
      id: credential.id,
      rawId: toBase64url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment || null,
      clientExtensionResults: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {},
      response: { clientDataJSON: toBase64url(response.clientDataJSON) }
    };
    if (response.attestationObject) {
      json.response.attestationObject = toBase64url(response.attestationObject);
      json.response.transports = response.getTransports ? response.getTransports() : [];
    } else {
      json.response.authenticatorData = toBase64url(response.authenticatorData);
      json.response.signature = toBase64url(response.signature);
      json.response.userHandle = response.userHandle ? toBase64url(response.userHandle) : null;
    }
    return json;
  }

  function post(url, securityID, body) {
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Accept': 'application/json',
        'Content-Type': 'application/json',
        'X-SecurityID': securityID
      },
      body: JSON.stringify(body || {})
    }).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (data) {
        if (!response.ok) {
          var error = new Error(data.error || 'Request failed');
          error.serverMessage = data.error || '';
          error.data = data;
          throw error;
        }
        return data;
      });
    });
  }

  function message(element, name) {
    var node = element.querySelector('[data-passkey-msg="' + name + '"]');
    return node ? node.textContent.trim() : '';
  }

  function setStatus(element, text) {
    var status = element.querySelector('[data-passkey-status]');
    if (status) {
      status.textContent = text || '';
    }
  }

  /** The user closed the dialog, or another request replaced this one: say nothing. */
  function isCancel(error) {
    return error && (error.name === 'NotAllowedError' || error.name === 'AbortError');
  }

  /** Can this browser create a passkey without a security key (device unlock, or phone)? */
  function canCreatePasskey() {
    if (typeof PublicKeyCredential.getClientCapabilities === 'function') {
      return PublicKeyCredential.getClientCapabilities().then(function (capabilities) {
        if (capabilities.passkeyPlatformAuthenticator || capabilities.userVerifyingPlatformAuthenticator) {
          return true;
        }
        return platformAuthenticator();
      }).catch(platformAuthenticator);
    }
    return platformAuthenticator();
  }

  function platformAuthenticator() {
    if (typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable !== 'function') {
      return Promise.resolve(false);
    }
    return PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().catch(function () { return false; });
  }

  // ------------------------------------------------------------ signals

  /** Run a Signal API call; never throws, never waits longer than a moment. */
  function quietly(call) {
    var attempt = Promise.resolve().then(call).catch(function () {});
    var timeout = new Promise(function (resolve) { setTimeout(resolve, 1500); });
    return Promise.race([attempt, timeout]);
  }

  /** The site's accepted passkeys per account: the browser hides that account's others. */
  function signalAccepted(list) {
    if (!supported || typeof PublicKeyCredential.signalAllAcceptedCredentials !== 'function' || !Array.isArray(list)) {
      return Promise.resolve();
    }
    return Promise.all(list.map(function (entry) {
      return quietly(function () {
        return PublicKeyCredential.signalAllAcceptedCredentials({
          rpId: entry.rpId,
          userId: entry.userId,
          allAcceptedCredentialIds: entry.credentialIds || []
        });
      });
    }));
  }

  /** The site does not know this passkey: the browser stops offering it. */
  function signalUnknown(entry) {
    if (!entry || !supported || typeof PublicKeyCredential.signalUnknownCredential !== 'function') {
      return Promise.resolve();
    }
    return quietly(function () {
      return PublicKeyCredential.signalUnknownCredential({ rpId: entry.rpId, credentialId: entry.credentialId });
    });
  }

  function initSignals(element) {
    var list;
    try {
      list = JSON.parse(element.getAttribute('data-passkey-signals') || '[]');
    } catch (e) {
      return;
    }
    signalAccepted(list);
  }

  // -------------------------------------------------------------- login

  function initLogin(element) {
    var securityID = element.getAttribute('data-security-id');
    var button = element.querySelector('[data-passkey-button]');
    var pending = null;
    var rearms = 0;

    function signIn(mediation) {
      if (pending) {
        pending.abort();
      }
      var controller = new AbortController();
      var asked = false;
      pending = controller;

      return post(element.getAttribute('data-options-url'), securityID)
        .then(function (json) {
          asked = true;
          var request = { publicKey: requestOptions(json), signal: controller.signal };
          if (mediation) {
            request.mediation = mediation;
          }
          return navigator.credentials.get(request);
        })
        .then(function (credential) {
          if (!credential) {
            return null;
          }
          setStatus(element, '');
          return post(element.getAttribute('data-login-url'), securityID, credentialJSON(credential));
        })
        .then(function (result) {
          if (result && result.redirect) {
            return signalAccepted(result.signals).then(function () {
              window.location.assign(result.redirect);
            });
          }
        })
        .catch(function (error) {
          if (controller.signal.aborted) {
            return;
          }
          if (!isCancel(error)) {
            setStatus(element, error.serverMessage || message(element, 'failed'));
          }
          // A passkey this site no longer knows: let the browser drop it before offering again.
          return signalUnknown(error && error.data && error.data.unknownCredential).then(function () {
            // The challenge is used up: arm the autofill again for a next try (not when the
            // options request itself failed, and only a few times, so it can never spin).
            pending = null;
            if (asked && rearms < 3) {
              rearms++;
              startAutofill();
            }
          });
        })
        .finally(function () {
          if (pending === controller) {
            pending = null;
          }
          if (button) {
            button.disabled = false;
          }
        });
    }

    function startAutofill() {
      if (typeof PublicKeyCredential.isConditionalMediationAvailable !== 'function') {
        return;
      }
      PublicKeyCredential.isConditionalMediationAvailable().then(function (available) {
        if (available && !pending) {
          signIn('conditional');
        }
      }).catch(function () {});
    }

    element.hidden = false;
    if (button) {
      button.addEventListener('click', function () {
        button.disabled = true;
        setStatus(element, '');
        signIn(null);
      });
    }
    startAutofill();
  }

  // ----------------------------------------------------------- register

  function initRegister(element) {
    var securityID = element.getAttribute('data-security-id');
    var button = element.querySelector('[data-passkey-button]');
    var skipURL = element.getAttribute('data-skip-url');

    if (!supported) {
      if (skipURL) {
        // After login: nothing to offer in this browser, go on.
        window.location.replace(skipURL);
        return;
      }
      var note = element.querySelector('[data-passkey-unsupported]');
      if (note) {
        note.hidden = false;
      }
      return;
    }

    canCreatePasskey().then(function (canCreate) {
      if (!canCreate && skipURL) {
        window.location.replace(skipURL);
        return;
      }
      // On the passkeys page a security key may still work, so always show the button there.
      button.hidden = false;
    });

    button.addEventListener('click', function () {
      button.disabled = true;
      setStatus(element, '');

      post(element.getAttribute('data-options-url'), securityID)
        .then(function (json) {
          return navigator.credentials.create({ publicKey: creationOptions(json) });
        })
        .then(function (credential) {
          return post(element.getAttribute('data-register-url'), securityID, credentialJSON(credential));
        })
        .then(function (result) {
          if (result && result.redirect) {
            window.location.assign(result.redirect);
          }
        })
        .catch(function (error) {
          button.disabled = false;
          if (error && error.name === 'InvalidStateError') {
            setStatus(element, message(element, 'exists'));
          } else if (!isCancel(error)) {
            setStatus(element, error.serverMessage || message(element, 'failed'));
          }
        });
    });
  }

  function init() {
    if (supported) {
      Array.prototype.forEach.call(document.querySelectorAll('[data-passkey-login]'), initLogin);
      Array.prototype.forEach.call(document.querySelectorAll('[data-passkey-signals]'), initSignals);
    }
    Array.prototype.forEach.call(document.querySelectorAll('[data-passkey-register]'), initRegister);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
