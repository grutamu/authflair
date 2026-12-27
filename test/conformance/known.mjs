// Where Authflair knowingly differs from what the suite prefers. Everything here is optional in the specifications. The run fails when a test warns
// about anything else, and also when one of these stops happening, so the list can't go stale.
const claimsInIdToken = { warnings: ['EnsureIdTokenDoesNotContainEmailForScopeEmail'], why: 'Apps that never call userinfo get the claims from the ID token.' };

export const known = {
  'oidcc-server': { warnings: ['EnsureIdTokenDoesNotContainNonRequestedClaims'], why: 'A type claim keeps ID tokens from being used as access tokens.' },
  'oidcc-scope-email': claimsInIdToken,
  'oidcc-alternate-happy-flow': claimsInIdToken,
  'oidcc-scope-profile': { warnings: ['VerifyScopesReturnedInUserInfoClaims'], why: 'Nobody is asked for their birthdate, gender or website.' },
  'oidcc-ensure-request-with-acr-values-succeeds': { warnings: ['ValidateIdTokenACRClaimAgainstAcrValuesRequest'], why: 'There is only one way to sign in, so no levels to choose from.' },
  'oidcc-claims-essential': { warnings: ['EnsureUserInfoContainsName'], why: 'Apps ask for scopes, not for single claims.' },
  'oidcc-scope-address': { skipped: true, why: 'Addresses are not stored.' },
  'oidcc-scope-phone': { skipped: true, why: 'Phone numbers are not stored.' },
  'oidcc-scope-all': { skipped: true, why: 'It includes addresses and phone numbers.' },
  'oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported': { skipped: true, why: 'Request objects are not supported.' },
};
