// Copyright The Phorepoc Authors
// SPDX-License-Identifier: BSD-2-Clause

// phtrust.cpp -- asks the platform's certificate store (the file token server) what the user changed about the image's
// certificate authorities in the Control Panel, for the engine (ph_eng_set_trust; webcore/PhTrustSymbian.cpp reads the answer).
// Called on the engine's network threads. The request and its answer are described in core's
// os/toolchain/shims/fstoken_trust/trustchanges.h. A store without them (the property does not exist after a client
// connected) is not asked: it would panic the client.
#include <e32std.h>
#include <e32property.h>
#include <e32debug.h>
#include "phtrust.h"

namespace
	{
	_LIT(KStoreServer, "!FSTokenServer");
	_LIT(KStoreImage, "fstokenserver");
	const TUid KStoreUid = {0x101F72A6};
	const TUint KChangesProperty = 1;
	const TInt KChangesRequest = 200;
	const TInt KCertStoreToken = 1;			// a session's version names the token and the protocol
	const TInt KStoreProtocol = 2;
	const TInt KFirstSize = 4096;
	const TInt KLargest = 4 * 1024 * 1024;	// more is a damaged answer

	TInt StartStore()
		{
		RProcess store;
		TInt r = store.Create(KStoreImage, KNullDesC, TUidType(KNullUid, KNullUid, KStoreUid));
		if (r != KErrNone)
			return r;
		TRequestStatus ready;
		store.Rendezvous(ready);
		if (ready == KRequestPending)
			store.Resume();
		else
			store.Kill(KErrNone);
		User::WaitForRequest(ready);
		r = store.ExitType() == EExitPanic ? KErrGeneral : ready.Int();
		store.Close();
		return r == KErrAlreadyExists ? KErrNone : r;
		}

	class RCertStore : public RSessionBase
		{
	public:
		TInt Connect()
			{
			TInt r = Open();
			if (r == KErrNotFound || r == KErrServerTerminated)
				{
				r = StartStore();
				if (r == KErrNone)
					r = Open();
				}
			return r;
			}
		TInt Changes(TDes8& aAnswer) const { return SendReceive(KChangesRequest, TIpcArgs(0, 0, 0, &aAnswer)); }
	private:
		TInt Open() { return CreateSession(KStoreServer, TVersion(KCertStoreToken, KStoreProtocol, 0), 1); }
		};

	TInt ChangesProperty()
		{
		TInt value = 0;
		return RProperty::Get(KStoreUid, KChangesProperty, value) == KErrNone ? value : 0;
		}

	TInt Word(const TUint8* aAt) { return aAt[0] | aAt[1] << 8 | aAt[2] << 16 | aAt[3] << 24; }

	TBool gNoStore = EFalse;	// once without a store: not tried again with every connection
	}

extern "C" int phtrust_serial(void)
	{
	TInt value = ChangesProperty();
	if (value != 0 || gNoStore)
		return value;
	RCertStore store;			// the property exists once somebody opened the store
	const TInt r = store.Connect();
	store.Close();
	value = ChangesProperty();
	if (value == 0)
		{
		gNoStore = ETrue;
		RDebug::Printf("PH: [phewebengine_webkit] no certificate store to ask (%d): the image's authorities count alone", r);
		}
	return value;
	}

extern "C" int phtrust_changes(void (*aSink)(void*, const unsigned char*, int), void* aCtx, int* aSerial)
	{
	RCertStore store;
	TInt r = store.Connect();
	if (r != KErrNone)
		return r;
	RBuf8 answer;
	TInt size = KFirstSize;
	// the store may grow between two requests: a few tries
	for (TInt i = 0; i < 4; ++i)
		{
		answer.Close();
		r = answer.Create(size);
		if (r != KErrNone)
			break;
		answer.SetLength(size);			// the store measures the length, not the maximum
		r = store.Changes(answer);
		if (r != KErrOverflow || answer.Length() < 4)
			break;
		const TInt needed = Word(answer.Ptr());
		if (needed <= size || needed > KLargest)
			break;
		size = needed;
		}
	if (r == KErrNone && answer.Length() < 8)
		r = KErrCorrupt;
	if (r == KErrNone)
		{
		*aSerial = Word(answer.Ptr() + 4);
		aSink(aCtx, answer.Ptr(), answer.Length());
		}
	answer.Close();
	store.Close();
	return r;
	}
