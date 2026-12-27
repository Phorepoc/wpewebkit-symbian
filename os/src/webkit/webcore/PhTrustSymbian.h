// Copyright The Phorepoc Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * PhTrustSymbian.h -- the certificate authorities of the engine's TLS connections, and what the frontend shows about a page's
 * certificates (PhTrustSymbian.cpp).
 */
#pragma once

#include <wtf/URL.h>
#include <wtf/Vector.h>
#include <wtf/text/CString.h>
#include <wtf/text/WTFString.h>

namespace WebCore {

class CertificateInfo;

// ---- the authorities: \resource\ssl\ca-bundle.crt with the changes the user made in the Control Panel ----------------------
// Where the changes come from (the embedder has the platform's certificate store; without a source the bundle counts alone).
// serial: another number after each change, odd = there are changes. changes: hands the store's answer to `sink`, which copies
// it, and says which serial it belongs to; not 0 = the user's choice is unknown. Both are called on the curl threads.
using PhTrustSerial = int (*)();
using PhTrustChanges = int (*)(void (*sink)(void* context, const uint8_t* data, int length), void* context, int* serial);
void phTrustSource(PhTrustSerial, PhTrustChanges);

bool phTrustApply(void* sslCtx);   // for each new TLS context (CurlHandle::willSetupSslCtx); false = nothing can be verified
CString phTrustKey();              // names the current authorities: connections and sessions of another key are not used again

// ---- the certificates of a page --------------------------------------------------------------------------------------------
enum class PhCertificateError : int { None, Unknown, NoIssuer, Signature, NotYetValid, Expired, SelfSigned, Revoked, WrongHost };

struct PhCertificate {
    Vector<uint8_t> der;
    PhCertificateError error { PhCertificateError::None };
};
// the site's certificate first; `refused`: curl did not accept the connection because of them
Vector<PhCertificate> phCertificates(const CertificateInfo&, bool refused);

// What ResourceHandleSymbian.cpp learnt about the server of a page, for the embedder (a ResourceResponse carries the
// certificates only, a ResourceError nothing of the kind). Main thread.
struct PhConnection {
    String protocol, cipher;
};
void phNoteConnection(const URL&, PhConnection&&);
PhConnection phConnectionOf(const URL&);
void phNoteRefused(const URL&, Vector<PhCertificate>&&);
Vector<PhCertificate> phTakeRefused(const URL&);   // empty: the load of this address did not fail because of certificates

} // namespace WebCore
