import { createLocalJWKSet, jwtVerify } from "jose";

export async function verifyTransparentToken(token: string, jwks: any, issuerUrl: string) {
  const draftPayload = decodeJwtPayloadSafe(token);
  const JWKS = createLocalJWKSet(jwks);
  const { payload } = await jwtVerify(token, JWKS, {
    issuer: [normalizeIssuer(issuerUrl)].concat(
      (draftPayload?.["iss"] ? [draftPayload["iss"]] : []) as string[],
    ),
  });
  return payload;
}
