// Copyright The Phorepoc Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * CurlSSLHandleSymbian.cpp -- the platform half of CurlSSLHandle (the PlayStation
 * port takes its roots from a system certificate store). Nothing to set here: the authorities go into each TLS context as one
 * shared store (PhTrustSymbian.cpp), not as a file that curl reads for every connection. Cipher and curve lists stay unset:
 * OpenSSL's defaults.
 */

#include "config.h"
#include "CurlSSLHandle.h"

namespace WebCore {

void CurlSSLHandle::platformInitialize()
{
}

} // namespace WebCore
