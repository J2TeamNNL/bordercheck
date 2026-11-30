// Run by "bordercheck warp-key" (macOS), as root inside the person's login
// session. In the System keychain, the private key of each certificate named
// like a Cloudflare device ID gets "Allow all applications to access this
// item" for the access entry that covers signing, as Keychain Access does.
// Nothing else is touched. Prints "keys N changed M", after "error: …" if any.
ObjC.import('Foundation'); ObjC.import('Security');
ObjC.bindFunction('SecKeychainItemCopyAccess', ['int', ['id', 'id*']]);
ObjC.bindFunction('SecKeychainItemSetAccess', ['int', ['id', 'id']]);
ObjC.bindFunction('SecAccessCopyACLList', ['int', ['id', 'id*']]);
ObjC.bindFunction('SecACLCopyAuthorizations', ['id', ['id']]);
ObjC.bindFunction('SecACLCopyContents', ['int', ['id', 'id*', 'id*', 'unsigned short*']]);
ObjC.bindFunction('SecACLSetContents', ['int', ['id', 'id', 'id', 'unsigned short']]);
function run() {
  const u = (c) => ObjC.unwrap(ObjC.castRefToObject(c));
  const d = {}; d[u($.kSecClass)] = u($.kSecClassIdentity); d[u($.kSecMatchLimit)] = u($.kSecMatchLimitAll); d[u($.kSecReturnRef)] = true;
  const out = Ref();
  let s = $.SecItemCopyMatching($(d), out);
  if (s !== 0) return 'error: identities ' + s;
  const ids = ObjC.castRefToObject(out[0]);
  let found = 0, changed = 0; const errs = [];
  for (let i = 0; i < ids.count; i++) {
    const id = ids.objectAtIndex(i); const cert = Ref();
    if ($.SecIdentityCopyCertificate(id, cert) !== 0) continue;
    const name = u($.SecCertificateCopySubjectSummary(cert[0]));
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(name)) continue;
    // Cloudflare's own issuer ("Managed CA <account>", O=CLOUDFLARE, INC.), as well as the name.
    const issuer = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(ObjC.castRefToObject($.SecCertificateCopyNormalizedIssuerSequence(cert[0])), $.NSISOLatin1StringEncoding)) || '';
    if (issuer.indexOf('CLOUDFLARE') < 0) continue;
    const key = Ref();
    if ($.SecIdentityCopyPrivateKey(id, key) !== 0) continue;
    const k = ObjC.castRefToObject(key[0]); const access = Ref(), list = Ref();
    if ($.SecKeychainItemCopyAccess(k, access) !== 0 || $.SecAccessCopyACLList(access[0], list) !== 0) continue;
    let touch = false;
    for (let j = 0; j < list[0].count; j++) {
      const acl = list[0].objectAtIndex(j);
      const auths = ObjC.deepUnwrap($.SecACLCopyAuthorizations(acl)) || [];
      if (auths.indexOf('ACLAuthorizationSign') < 0) continue;
      const apps = Ref(), desc = Ref(), prompt = Ref();
      if ($.SecACLCopyContents(acl, apps, desc, prompt) !== 0) continue;
      const any = !(apps[0] && apps[0].count !== undefined);
      found++;
      if (any) continue;
      s = $.SecACLSetContents(acl, $(), desc[0], prompt[0]); // nil application list: any application
      if (s !== 0) { errs.push('acl ' + s); continue; }
      touch = true;
    }
    if (touch) { s = $.SecKeychainItemSetAccess(k, access[0]); if (s === 0) changed++; else errs.push('save ' + s); }
  }
  return (errs.length ? 'error: ' + errs.join(', ') + '; ' : '') + 'keys ' + found + ' changed ' + changed;
}
