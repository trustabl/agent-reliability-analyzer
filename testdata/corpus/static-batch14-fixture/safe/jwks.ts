import { createLocalJWKSet, jwtVerify } from "jose";

export async function verifyTransparentToken(token: string, jwks: any, issuerUrl: string) {
  const JWKS = createLocalJWKSet(jwks);
  const { payload } = await jwtVerify(token, JWKS, {
    algorithms: ["RS256"],
    issuer: normalizeIssuer(issuerUrl),
  });
  return payload;
}
