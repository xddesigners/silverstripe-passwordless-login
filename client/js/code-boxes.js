/**
 * Login code as separate boxes, one per digit, for xddesigners/silverstripe-passwordless-login
 * (PasswordlessLoginHandler.code_boxes).
 *
 *  input[data-code-boxes]   the code field; the attribute holds the number of digits
 *
 * Progressive enhancement: the original field stays in the form, visually hidden, and is what gets
 * submitted, so without JavaScript the normal text field just works. The boxes handle typing (moves on
 * by itself), pasting the whole code into any box, one-time-code autofill ("code from e-mail" on
 * iOS/Android), backspace and the arrow keys. No dependencies.
 */
(function () {
  'use strict';

  function init(source) {
    if (source.getAttribute('data-code-boxes-ready')) {
      return;
    }
    source.setAttribute('data-code-boxes-ready', '1');

    var length = parseInt(source.getAttribute('data-code-boxes'), 10) || 6;
    var boxLabel = source.getAttribute('data-code-boxes-label') || 'Digit {n} of {total}';
    var label = source.id ? document.querySelector('label[for="' + source.id + '"]') : null;

    var group = document.createElement('div');
    group.className = 'passwordless-login__code-boxes';
    group.setAttribute('role', 'group');
    group.setAttribute('aria-label', label ? label.textContent.trim() : 'Code');

    var boxes = [];
    for (var i = 0; i < length; i++) {
      var box = document.createElement('input');
      box.type = 'text';
      box.className = 'text form-control passwordless-login__code-box';
      box.setAttribute('inputmode', 'numeric');
      box.setAttribute('autocomplete', i === 0 ? 'one-time-code' : 'off');
      box.setAttribute('aria-label', boxLabel.replace('{n}', String(i + 1)).replace('{total}', String(length)));
      if (source.id) {
        box.id = source.id + '_' + (i + 1);
      }
      group.appendChild(box);
      boxes.push(box);
    }
    source.parentNode.insertBefore(group, source);

    // The original field stays in the form (the value that is sent; the field without JavaScript), hidden.
    // "required" moves to the first box, so an empty submit points at a box the visitor can see.
    source.classList.add('passwordless-login__code-source');
    source.setAttribute('tabindex', '-1');
    source.setAttribute('aria-hidden', 'true');
    source.removeAttribute('autocomplete');
    if (source.required) {
      source.required = false;
      boxes[0].required = true;
    }
    if (label && boxes[0].id) {
      label.setAttribute('for', boxes[0].id);
    }

    function sync() {
      source.value = boxes.map(function (box) { return box.value; }).join('');
    }

    /** Put digits in the boxes from position `from`; then focus the next empty box, or Sign in when full. */
    function fill(from, digits) {
      for (var k = 0; k < digits.length && from + k < length; k++) {
        boxes[from + k].value = digits.charAt(k);
      }
      sync();
      if (source.value.length === length) {
        var submit = source.form ? source.form.querySelector('[name="action_doVerify"]') : null;
        (submit || boxes[length - 1]).focus();
      } else {
        boxes[Math.min(from + digits.length, length - 1)].focus();
      }
    }

    boxes.forEach(function (box, index) {
      box.addEventListener('focus', function () {
        box.select();
      });
      box.addEventListener('input', function () {
        // Digits only; autofill may put the whole code into one box.
        var digits = box.value.replace(/\D/g, '');
        box.value = '';
        if (digits) {
          fill(index, digits);
        } else {
          sync();
        }
      });
      box.addEventListener('paste', function (event) {
        var text = ((event.clipboardData || window.clipboardData).getData('text') || '').replace(/\D/g, '');
        if (text) {
          event.preventDefault();
          // A whole code always starts in the first box, wherever it is pasted.
          fill(text.length >= length ? 0 : index, text);
        }
      });
      box.addEventListener('keydown', function (event) {
        if (event.key === 'Backspace' && !box.value && index > 0) {
          event.preventDefault();
          boxes[index - 1].value = '';
          boxes[index - 1].focus();
          sync();
        } else if (event.key === 'ArrowLeft' && index > 0) {
          event.preventDefault();
          boxes[index - 1].focus();
        } else if (event.key === 'ArrowRight' && index < length - 1) {
          event.preventDefault();
          boxes[index + 1].focus();
        }
      });
    });

    var existing = (source.value || '').replace(/\D/g, '');
    if (existing) {
      fill(0, existing);
    } else {
      boxes[0].focus();
    }
  }

  function run() {
    Array.prototype.forEach.call(document.querySelectorAll('input[data-code-boxes]'), init);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', run);
  } else {
    run();
  }
})();
