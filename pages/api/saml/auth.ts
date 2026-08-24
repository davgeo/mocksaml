import { createHash } from 'crypto';
import config from 'lib/env';
import type { NextApiRequest, NextApiResponse } from 'next';
import type { User } from 'types';
import saml from '@boxyhq/saml20';
import { getEntityId } from 'lib/entity-id';

type ClaimValue = string | string[];

type Claims = {
  email: string;
  raw: Record<string, ClaimValue>;
};

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isClaimValue = (value: unknown): value is ClaimValue =>
  typeof value === 'string' || (Array.isArray(value) && value.every((item) => typeof item === 'string'));

const isClaims = (value: unknown): value is Claims => {
  if (!isPlainObject(value) || typeof value.email !== 'string' || !isPlainObject(value.raw)) {
    return false;
  }

  return Object.entries(value.raw).every(([name, claimValue]) => name.length > 0 && isClaimValue(claimValue));
};

const resolveClaimValue = (value: string, replacements: Record<string, string>) =>
  Object.entries(replacements).reduce(
    (result, [placeholder, replacement]) => result.replaceAll(`{{${placeholder}}}`, replacement),
    value
  );

const resolveClaims = (claims: Claims, replacements: Record<string, string>): Claims => ({
  email: resolveClaimValue(claims.email, replacements),
  raw: Object.fromEntries(
    Object.entries(claims.raw).map(([name, value]) => [
      name,
      Array.isArray(value)
        ? value.map((item) => resolveClaimValue(item, replacements))
        : resolveClaimValue(value, replacements),
    ])
  ),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === 'POST') {
    const { email, audience, acsUrl, id, relayState, claims } = req.body;

    if (!email.endsWith('@example.com') && !email.endsWith('@example.org')) {
      return res.status(403).send(`${email} denied access`);
    }

    const userId = createHash('sha256').update(email).digest('hex');
    const userName = email.split('@')[0];

    const user: User = {
      id: userId,
      email,
      firstName: userName,
      lastName: userName,
    };
    const defaultClaims: Claims = {
      email: user.email,
      raw: user,
    };

    if (claims !== undefined && !isClaims(claims)) {
      return res.status(400).send('Claims must contain an email and a raw object of string values.');
    }

    const resolvedClaims = resolveClaims(claims || defaultClaims, {
      email: user.email,
      username: userName,
      id: userId,
    });

    const xmlSigned = await saml.createSAMLResponse({
      issuer: getEntityId(config.entityId, req.query.namespace as any),
      audience,
      acsUrl,
      requestId: id,
      claims: resolvedClaims,
      privateKey: config.privateKey,
      publicKey: config.publicKey,
    });

    const encodedSamlResponse = Buffer.from(xmlSigned).toString('base64');
    const html = saml.createPostForm(acsUrl, [
      {
        name: 'RelayState',
        value: relayState,
      },
      {
        name: 'SAMLResponse',
        value: encodedSamlResponse,
      },
    ]);

    res.send(html);
  } else {
    res.status(405).send(`Method ${req.method} Not Allowed`);
  }
}
