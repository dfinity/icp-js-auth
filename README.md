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

To avoid notifying someone already looking at the app, decide in the canister at send time, not in the service worker. While the app's page has focus it reports to the canister every 5 seconds, and the canister skips sending to a recipient whose last report landed within the last 10 seconds.

## Documentation

- [Guides](https://docs.internetcomputer.org/guides/authentication/internet-identity/): project setup, identity attributes, one-click sign-in, enterprise SSO, and shared sessions across subdomains.
- [API reference and upgrade guides](https://js.icp.build/auth/latest/).

## Contributing

Contributions are welcome! Please see the [contribution guide](./.github/CONTRIBUTING.md) for more information.

## License

This project is licensed under the [Apache-2.0](./LICENSE) license.
