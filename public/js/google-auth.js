const HVGoogle = (() => {
  const errors = {
    cancelled: 'Google sign-in was cancelled. Try again when you’re ready.',
    failed: 'Google sign-in could not be completed. Please try again.',
    existing: 'This email already has an account. Log in with your password, then connect Google from your dashboard.',
    signup: 'This Google account is not connected to HireVerity.',
    email: 'Google could not verify ownership of this email. Create an account with email and password, verify your email, then connect Google from your dashboard.',
    mismatch: 'Choose the Google account that uses your HireVerity email.',
    expired: 'Your Google sign-in session expired. Please try again.',
  };

  function nextPath(value) {
    if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || /[\\\x00-\x1f\x7f]/.test(value)) return '';
    const url = new URL(value, location.origin);
    if (url.origin !== location.origin || url.pathname.startsWith('//')) return '';
    return url.pathname + url.search + url.hash;
  }

  function authPage(path) {
    const next = nextPath(HV.qs('next'));
    return next ? path + '?next=' + encodeURIComponent(next) : path;
  }

  function enabled() {
    return HV.api('/api/config').then((config) => config.google_auth === true, () => false);
  }

  function notice(element, intent) {
    const error = HV.qs('google_error');
    if (error && Object.hasOwn(errors, error)) {
      element.textContent = intent === 'link' && error === 'existing'
        ? 'This Google account is already connected to another HireVerity account.'
        : errors[error];
      if (error === 'signup' && intent === 'login') {
        const register = document.createElement('a');
        register.href = authPage('/register');
        register.textContent = 'Create a candidate account';
        element.append(' ', register, '.');
      }
      element.hidden = false;
    } else if (intent === 'link' && HV.qs('google') === 'linked') {
      element.classList.replace('bad', 'ok');
      element.textContent = 'Your Google account is connected.';
      element.hidden = false;
    }
  }

  async function start(button, body) {
    button.disabled = true;
    try {
      const { url } = await HV.api('/api/auth/google/start', { body });
      const redirect = new URL(url);
      if (redirect.origin !== 'https://accounts.google.com') throw new Error(errors.failed);
      location.assign(redirect.href);
    } catch (error) {
      HV.toast(error instanceof TypeError ? errors.failed : error.message, true);
      button.disabled = false;
    }
  }

  return { authPage, enabled, nextPath, notice, start };
})();
