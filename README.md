# @icp-sdk/auth

[![NPM Version](https://img.shields.io/npm/v/%40icp-sdk%2Fauth)](https://www.npmjs.com/package/@icp-sdk/auth)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

Authentication library for Internet Computer web apps.

> Still using `@dfinity/auth-client`? Migrate to [`@icp-sdk/auth`](https://js.icp.build/auth/latest/upgrading/v4)!

## Installation

```shell
npm install @icp-sdk/auth @icp-sdk/core
```

This package is only meant to be used in **browser** environments.

## Usage

```typescript
import { AuthClient } from '@icp-sdk/auth/client';

const authClient = new AuthClient();

await authClient.signIn();
const identity = await authClient.getIdentity();
console.log('Signed in as', identity.getPrincipal().toText());

await authClient.signOut();
```

### Notifications while the app is in view

`fetchNotificationPayload` answers what to show for a push whether or not the app is open. An app that stays quiet while one of its windows is in front checks that in its own service worker before showing:

```typescript
self.addEventListener('push', (event) => {
  event.waitUntil(
    (async () => {
      const payload = await authClient.fetchNotificationPayload(event);
      if (!payload.options.data.show) return;
      const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
      const isInView = windows.some(
        (window) => window.focused && window.visibilityState === 'visible',
      );
      if (isInView) return;
      await self.registration.showNotification(payload.title, { ...payload.options });
    })(),
  );
});
```

Apple's WebKit expects every push to show a notification, so there an app shows it even while in view.

## Documentation

- [Guides](https://docs.internetcomputer.org/guides/authentication/internet-identity/): project setup, identity attributes, one-click sign-in, enterprise SSO, and shared sessions across subdomains.
- [API reference and upgrade guides](https://js.icp.build/auth/latest/).

## Contributing

Contributions are welcome! Please see the [contribution guide](./.github/CONTRIBUTING.md) for more information.

## License

This project is licensed under the [Apache-2.0](./LICENSE) license.
