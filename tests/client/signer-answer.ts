import type { PublicKey } from '@icp-sdk/core/agent';
import { DelegationChain, Ed25519KeyIdentity } from '@icp-sdk/core/identity';
import { Principal } from '@icp-sdk/core/principal';

const II_CANISTER = Principal.fromText('rdmx6-jaaaa-aaaaa-aaadq-cai');

const toBase64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const fromBase64 = (value: string): Uint8Array =>
  Uint8Array.from(atob(value), (char) => char.charCodeAt(0));

export type Request = { id: string; method: string; params: Record<string, unknown> };

/** What Internet Identity answers a sign-in or an attribute request with. */
export async function answer(request: Request) {
  if (request.method === 'ii-icrc3-attributes') {
    return {
      jsonrpc: '2.0',
      id: request.id,
      result: { data: btoa('attributes'), signature: btoa('signature') },
    };
  }
  const sessionKey = fromBase64(request.params.sessionPublicKey as string);
  const chain = await DelegationChain.create(
    Ed25519KeyIdentity.generate(),
    { toDer: () => sessionKey } as unknown as PublicKey,
    new Date(Date.now() + 3.6e6),
    { targets: [II_CANISTER] },
  );
  return {
    jsonrpc: '2.0',
    id: request.id,
    result: {
      publicKey: toBase64(new Uint8Array(chain.publicKey)),
      signerDelegation: chain.delegations.map((sd) => ({
        delegation: {
          pubkey: toBase64(new Uint8Array(sd.delegation.pubkey)),
          expiration: sd.delegation.expiration.toString(),
          targets: sd.delegation.targets?.map((t) => t.toText()),
        },
        signature: toBase64(new Uint8Array(sd.signature)),
      })),
    },
  };
}
