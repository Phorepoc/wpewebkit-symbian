// Copyright The Phorepoc Authors
// SPDX-License-Identifier: BSD-2-Clause

// phewebengine_webkit.cpp -- the WebKit engine as a Phorepoc web-engine package: an ECom plug-in implementing the PheWebEngineApi
// table (webengine repository, interface 0xE7016B01) over the existing embedding seam (PhEngineApi.h, the same engine thread
// that browserengine.dll / phebrctl drives). A thin function table: every call maps to a ph_eng_* call, the events are translated,
// the pixels are the engine's own buffer. Capabilities are reported honestly -- see KCaps below.
#include <e32std.h>
#include <e32base.h>
#include <e32debug.h>
#include <e32math.h>
#include <e32hal.h>
#include <es_sock.h>
#include <es_enum.h>
#include <centralrepository.h>
#include <ecom/implementationproxy.h>
#include <string.h>
#include <phorepoc/phewebengine_ecom.h>
#include "PhEngineApi.h"
#include "phtrust.h"

namespace
{

// ---- the engine thread (one per process) ------------------------------------------------------------------------------------
PheNotify gNotify = NULL;
void* gNotifyCtx = NULL;
RThread gEngine;
TBool gEngineStarted = EFalse;
TBool gNetGiven = EFalse;

// The threads of this process that ran before the engine started. Every later one is the engine's (phengine and the WTF
// threads it creates: Web Workers, the GC, timers), and runs code of this DLL: they are stopped before it unloads, or they
// fault at "(no code segment)" once the frontend has closed it.
const TInt KMaxPreThreads = 64;
TThreadId gPreThreads[KMaxPreThreads];
TInt gPreThreadCount = 0;

void SnapshotThreads()
	{
	gPreThreadCount = 0;
	const TProcessId me = RProcess().Id();
	TFindThread f(_L("*"));
	TFullName name;
	while (f.Next(name) == KErrNone && gPreThreadCount < KMaxPreThreads)
		{
		RThread t;
		if (t.Open(f) != KErrNone)
			continue;
		RProcess p;
		if (t.Process(p) == KErrNone)
			{
			if (p.Id() == me)
				gPreThreads[gPreThreadCount++] = t.Id();
			p.Close();
			}
		t.Close();
		}
	}

// kills the engine thread, then every thread of this process that started after the snapshot (not the caller)
void StopEngineThreads()
	{
	if (!gEngineStarted)
		return;
	// let the engine loop end by itself first (up to 1 s), so it writes the local storage it has not saved yet
	ph_eng_quit();
	for (TInt i = 0; i < 50 && ph_eng_running(); ++i)
		User::After(20000);
	gEngine.Kill(KErrNone);
	gEngine.Close();
	gEngineStarted = EFalse;
	const TProcessId me = RProcess().Id();
	const TThreadId self = RThread().Id();
	TInt killed = 0;
	TFindThread f(_L("*"));
	TFullName name;
	while (f.Next(name) == KErrNone)
		{
		RThread t;
		if (t.Open(f) != KErrNone)
			continue;
		RProcess p;
		TBool ours = EFalse;
		if (t.Process(p) == KErrNone)
			{
			ours = p.Id() == me;
			p.Close();
			}
		if (ours && t.Id() != self && t.ExitType() == EExitPending)
			{
			TBool pre = EFalse;
			for (TInt i = 0; i < gPreThreadCount && !pre; ++i)
				pre = gPreThreads[i] == t.Id();
			if (!pre)
				{
				t.Kill(KErrNone);
				++killed;
				}
			}
		t.Close();
		}
	RDebug::Printf("PH: [phewebengine_webkit] engine stopped, %d engine threads killed", killed);
	}

// ON THE ENGINE THREAD: forward to the frontend's notify (which only completes a request on the UI thread)
void NotifyTrampoline(void*, int aView)
	{
	if (gNotify)
		gNotify(gNotifyCtx, aView);
	}

TInt EngineThreadFn(TAny*)
	{
	CTrapCleanup* cleanup = CTrapCleanup::New();
	ph_eng_main(NotifyTrampoline, NULL);
	delete cleanup;
	return KErrNone;
	}

void Narrow(const TDesC& aSrc, TDes8& aDst)
    {
    aDst.Zero();
    for (TInt i = 0; i < aSrc.Length() && aDst.Length() < aDst.MaxLength(); ++i)
        aDst.Append(aSrc[i] < 0x80 ? (TUint8)aSrc[i] : '?');
    }

// The engine holds a connection of its own for as long as it runs (setdefaultif only names the interface: the network layer
// closes a connection when its last socket is gone, and the next page then does not find it).
RSocketServ gSockServ;
RConnection gAttached;
TBool gAttachedOpen = EFalse;

// Starts the system's default connection, as every program does, and waits at most a minute (joining a wireless network takes a
// while). gAttached is open; it is closed when this fails.
TInt StartDefaultConnection()
    {
    RTimer timer;
    TInt r = timer.CreateLocal();
    if (r != KErrNone)
        {
        gAttached.Close();
        return r;
        }
    TRequestStatus st, late;
    timer.After(late, 60 * 1000000);
    gAttached.Start(st);
    User::WaitForRequest(st, late);
    if (st != KRequestPending)
        {
        timer.Cancel();
        User::WaitForRequest(late);
        r = st.Int();
        if (r != KErrNone)
            gAttached.Close();
        }
    else
        {
        gAttached.Close();      // ends the request
        User::WaitForRequest(st);
        r = KErrTimedOut;
        }
    timer.Close();
    return r;
    }

// ETrue: a connection is held from now on, aName = the name of its access point
TBool HoldConnection(TDes8& aName)
    {
    TInt r = gSockServ.Connect();
    if (r != KErrNone)
        return EFalse;
    TUint count = 0;
    TInt up = KErrNotFound;
    r = gAttached.Open(gSockServ);
    if (r == KErrNone)
        {
#ifdef __arm__      // x86: never attached to a connection of another process, which may be going down (nettest exiting)
        r = gAttached.EnumerateConnections(count);
        for (TUint i = 1; r == KErrNone && i <= count && up != KErrNone; ++i)
            {
            TPckgBuf<TConnectionInfo> info;
            up = gAttached.GetConnectionInfo(i, info);
            if (up == KErrNone)
                up = gAttached.Attach(info, RConnection::EAttachTypeNormal);
            }
#endif
        if (up != KErrNone)
            up = StartDefaultConnection();
        }
    TBuf<64> iapName;
    _LIT(KIapName, "IAP\\Name");
    if (up == KErrNone && (gAttached.GetDesSetting(KIapName, iapName) != KErrNone || iapName.Length() == 0))
        {
        gAttached.Close();
        up = KErrNotFound;
        }
    Narrow(iapName, aName);
    RDebug::Printf("PH: [phewebengine_webkit] network: %d up, held %d '%S'", count, up, &aName);
    if (up != KErrNone)
        gSockServ.Close();
    return up == KErrNone;
    }

// The engine's default interface (curl's setdefaultif): the access point of a connection that is up, else of the system's
// default one. Before every page (the UI thread; joining a wireless network blocks it for a while), so that a connection that
// was missing or went down since is made then.
void EnsureNetwork()
	{
	if (gNetGiven)
		return;
	if (gAttachedOpen)
		{
		TUint count = 0;
		if (gAttached.EnumerateConnections(count) == KErrNone && count > 0)
			return;
		gAttached.Close();
		gSockServ.Close();
		gAttachedOpen = EFalse;
		}
	TBuf8<96> name;
	gAttachedOpen = HoldConnection(name);
	if (!gAttachedOpen)
		name.Zero();				// no network: the page says so
	TBuf8<100> z(name);
	z.Append(0);
	ph_eng_set_iap((const char*)z.Ptr());
	}

void StartEngineL()
	{
	if (gEngineStarted)
		return;
	// the User-Agent: CenRep 0xE7015B01 key 1 (set by the image); empty/missing = the engine's default
		{
		TBuf<512> ua;
		CRepository* repo = NULL;
		TRAPD(re, repo = CRepository::NewL(TUid::Uid(0xE7015B01)));
		TInt ge = re;
		if (re == KErrNone)
			{
			ge = repo->Get(1, ua);
			delete repo;
			}
		ph_eng_set_useragent(ua.Ptr(), ge == KErrNone ? ua.Length() : 0);
		}
	// its own heap (WebKit allocates through malloc = this thread's heap) and the flexible memory model's largest stack.
	// Heap max = half the device's RAM (a max only reserves address space; pages are committed as used; the rest of the
	// process needs room too), halved while the address space cannot reserve it (x32 refused 384 MB with KErrNoMemory, browser-frontend.md
	// 13.4). A fixed 128 MB ran out on old.reddit.com (bmalloc OOM, far 0xbbadbeef, while decoding a large script).
	_LIT(KName, "phengine");
	SnapshotThreads();
	// The heap is created HERE, not by RThread::Create(..., maxHeap): that one builds the heap in the new thread, so a max the
	// address space cannot hold comes back as the thread dying with KErrNoMemory (exit -4), never as an error to step down on.
	TInt maxHeap = 0x20000000;   // 512 MB at most: half of a 1 GB device, as phebrowser.exe's own heap there
		{
		TMemoryInfoV1Buf mi;
		if (UserHal::MemoryInfo(mi) == KErrNone && mi().iTotalRamInBytes > 0 && mi().iTotalRamInBytes / 2 < maxHeap)
			maxHeap = (mi().iTotalRamInBytes / 2) & ~0xFFFFF;
		}
	RHeap* heap = NULL;
	for (; maxHeap >= 0x04000000 && !heap; )
		{
		heap = UserHeap::ChunkHeap(NULL, 0x100000, maxHeap);
		if (!heap)
			maxHeap >>= 1;
		}
	RDebug::Printf("PH: [phewebengine_webkit] engine heap max %d MB (%s)", maxHeap >> 20, heap ? "ok" : "FAILED");
	if (!heap)
		User::Leave(KErrNoMemory);
	ph_eng_set_trust(phtrust_serial, phtrust_changes);
	TInt cr = gEngine.Create(KName, EngineThreadFn, 0x100000, heap, NULL);
	if (cr != KErrNone)
		heap->Close();
	User::LeaveIfError(cr);
	gEngine.SetPriority(EPriorityNormal);
	gEngine.Resume();
	gEngineStarted = ETrue;
	RDebug::Printf("PH: [phewebengine_webkit] engine thread started");
	}

// ---- the views the frontend created (UI thread only): poll(0) walks them round-robin --------------------------------------------
RArray<TInt> gViews;
TInt gNextPoll = 0;

// the security level the seam wants. A page never comes over a connection whose certificates were refused (the engine offers no
// way past them), and WebKit blocks or upgrades mixed content: PHE_SEC_MIXED does not occur.
int SeamSecurity(int aEngineLevel)
	{
	return aEngineLevel == PH_SEC_SECURE ? PHE_SEC_SECURE : aEngineLevel == PH_SEC_BROKEN ? PHE_SEC_BROKEN : PHE_SEC_NONE;
	}
int SecurityOf(int aView)
	{
	PhConnectionInfo con;
	return ph_eng_get_connection(aView, &con) == 0 ? SeamSecurity(con.security) : PHE_SEC_NONE;
	}

// the TKeyCode values the frontend forwards -> the Windows virtual-key codes the engine expects
int VirtualKey(int aCode)
	{
	switch (aCode)
		{
	case EKeyUpArrow: return 0x26;
	case EKeyDownArrow: return 0x28;
	case EKeyLeftArrow: return 0x25;
	case EKeyRightArrow: return 0x27;
	case EKeyPageUp: return 0x21;
	case EKeyPageDown: return 0x22;
	case EKeyEnter:
	case EKeyDevice3: return 0x0D;
	case EKeyTab: return 0x09;
	case EKeyBackspace: return 0x08;
	default: return 0;
		}
	}

// ---- the table ---------------------------------------------------------------------------------------------------------------
int A_init(PheNotify aNotify, void* aCtx)
	{
	gNotify = aNotify;
	gNotifyCtx = aCtx;
	TRAPD(r, StartEngineL());
	return r;
	}
void A_shutdown()
	{
	gNotify = NULL;
	for (TInt i = 0; i < gViews.Count(); ++i)
		ph_eng_view_destroy(gViews[i]);
	gViews.Close();
	StopEngineThreads();
	}
void A_set_useragent(const unsigned short* s, int len) { ph_eng_set_useragent(s, len); }
void A_set_iap(const char* n) { ph_eng_set_iap(n); gNetGiven = ETrue; }
void A_memory_pressure(int) {}
PheView A_new_view_id() { return ph_eng_new_view_id(); }
void A_view_create(PheView v, int w, int h, int /*aPrivate: PHE_CAP_PRIVATE is not offered*/, const unsigned char*, int)
	{
	gViews.Append(v);
	ph_eng_view_create(v, w, h);
	}
void A_view_destroy(PheView v)
	{
	ph_eng_view_destroy(v);
	const TInt ix = gViews.Find(v);
	if (ix >= 0)
		gViews.Remove(ix);
	}
void A_view_resize(PheView v, int w, int h) { ph_eng_view_resize(v, w, h); }
void A_view_visible(PheView v, int vis) { ph_eng_view_visible(v, vis); }
void A_view_suspend(PheView) {}
int A_view_save_state(PheView, unsigned char*, int) { return 0; }
void A_load(PheView v, const unsigned short* url, int len)
	{
	EnsureNetwork();
	ph_eng_load(v, url, len);
	}
void A_cmd(PheView v, int cmd)
	{
	if (cmd != PHE_CMD_STOP && cmd != PHE_CMD_ACTIVATE)
		EnsureNetwork();
	switch (cmd)
		{
	case PHE_CMD_STOP: ph_eng_cmd(v, PH_CMD_STOP); break;
	case PHE_CMD_RELOAD:
	case PHE_CMD_RELOAD_BYPASS_CACHE: ph_eng_cmd(v, PH_CMD_RELOAD); break;
	case PHE_CMD_BACK: ph_eng_cmd(v, PH_CMD_BACK); break;
	case PHE_CMD_FORWARD: ph_eng_cmd(v, PH_CMD_FORWARD); break;
	case PHE_CMD_ACTIVATE: ph_eng_cmd(v, PH_CMD_ACTIVATE); break;
	default: break;
		}
	}
void A_get_state(PheView v, PheViewState* out)
	{
	PhViewState st;
	ph_eng_get_state(v, &st);
	out->can_back = st.canBack;
	out->can_forward = st.canForward;
	out->loading = st.loading;
	out->progress = st.progress;
	out->security = SecurityOf(v);
	out->scroll_x = st.scrollX;
	out->scroll_y = st.scrollY;
	out->content_w = st.contentW;
	out->content_h = st.contentH;
	out->zoom_permille = st.zoomPermille > 0 ? st.zoomPermille : 1000;
	}
int A_get_str(PheView v, int which, unsigned short* buf, int cap)
	{
	int w = -1;
	switch (which)
		{
	case PHE_STR_URL: w = PH_STR_URL; break;
	case PHE_STR_TITLE: w = PH_STR_TITLE; break;
	case PHE_STR_ERROR: w = PH_STR_ERROR; break;
	case PHE_STR_NEWVIEW: w = PH_STR_NEWWIN; break;
	case PHE_STR_FOCUS_URL: w = PH_STR_FOCUS_URL; break;
	case PHE_STR_FOCUS_VALUE: w = PH_STR_FOCUS_VALUE; break;
	case PHE_STR_DL_URL: w = PH_STR_DL_URL; break;
	case PHE_STR_DL_NAME: w = PH_STR_DL_NAME; break;
	case PHE_STR_DL_MIME: w = PH_STR_DL_MIME; break;
	default: break;
		}
	return w < 0 ? 0 : ph_eng_get_str(v, w, buf, cap);
	}
// one engine event -> a seam event (FIRST_LAYOUT is dropped); returns 1 when aOut was filled
int Translate(int aView, const PhEvent& e, PheEvent* aOut)
	{
	aOut->view = aView;
	aOut->a = e.a;
	aOut->b = e.b;
	aOut->id = e.id;
	switch (e.kind)
		{
	case PH_EV_START: aOut->kind = PHE_EV_START; return 1;
	case PH_EV_COMMIT: aOut->kind = PHE_EV_COMMIT; aOut->b = SecurityOf(aView); return 1;
	case PH_EV_TITLE: aOut->kind = PHE_EV_TITLE; return 1;
	case PH_EV_PROGRESS: aOut->kind = PHE_EV_PROGRESS; return 1;
	case PH_EV_FINISHED: aOut->kind = PHE_EV_FINISHED; return 1;
	case PH_EV_FAILED: aOut->kind = PHE_EV_FAILED; return 1;
	case PH_EV_SECURITY: aOut->kind = PHE_EV_SECURITY; aOut->a = 0; aOut->b = SeamSecurity(e.a); return 1;
	case PH_EV_REPAINT: aOut->kind = PHE_EV_REPAINT; return 1;
	case PH_EV_HISTORY: aOut->kind = PHE_EV_HISTORY; return 1;
	case PH_EV_FOCUS: aOut->kind = PHE_EV_FOCUS; return 1;
	case PH_EV_NEW_WINDOW: aOut->kind = PHE_EV_NEW_VIEW; aOut->a = 0; return 1;
	case PH_EV_DOWNLOAD: aOut->kind = PHE_EV_DOWNLOAD; return 1;
	case PH_EV_DOWNLOAD_PROGRESS: aOut->kind = PHE_EV_DOWNLOAD_PROGRESS; return 1;
	case PH_EV_DOWNLOAD_DONE: aOut->kind = PHE_EV_DOWNLOAD_DONE; return 1;
	default: return 0;
		}
	}
int A_poll(PheView v, PheEvent* out)
	{
	PhEvent e;
	if (v != 0)
		{
		while (ph_eng_poll(v, &e))
			if (Translate(v, e, out))
				return 1;
		return 0;
		}
	const TInt n = gViews.Count();
	for (TInt k = 0; k < n; ++k)
		{
		const TInt ix = (gNextPoll + k) % n;
		while (ph_eng_poll(gViews[ix], &e))
			if (Translate(gViews[ix], e, out))
				{
				gNextPoll = ix;		// stay on this view until it is drained (event order per view)
				return 1;
				}
		}
	return 0;
	}
void A_dialog_reply(PheView, unsigned, int, const unsigned short*, int, const unsigned short*, int) {}
void A_scroll(PheView v, int dx, int dy) { ph_eng_scroll(v, dx, dy); }
void A_zoom(PheView v, int permille, int cx, int cy) { ph_eng_zoom(v, permille, cx, cy); }
void A_pointer(PheView v, int type, int x, int y)
	{
	switch (type)
		{
	case PHE_PTR_DOWN: ph_eng_pointer(v, PH_PTR_DOWN, x, y); break;
	case PHE_PTR_MOVE: ph_eng_pointer(v, PH_PTR_MOVE, x, y); break;
	case PHE_PTR_UP: ph_eng_pointer(v, PH_PTR_UP, x, y); break;
	default: break;		// long press: no context menu in the engine yet
		}
	}
// scan_code: a Symbian TKeyCode for the editing / arrow keys (EKeyBackspace, EKeyEnter, EKeyUpArrow...), 0 for a character
void A_key(PheView v, int scan, int unicode, int down)
	{
	const int vk = scan ? VirtualKey(scan) : 0;
	ph_eng_key(v, vk, unicode, down);
	}
void A_text(PheView v, const unsigned short* s, int len)
	{
	for (int i = 0; i < len; ++i)
		{
		ph_eng_key(v, 0, s[i], 1);
		ph_eng_key(v, 0, s[i], 0);
		}
	}
void A_set_field(PheView v, const unsigned short* s, int len) { ph_eng_set_field(v, s, len); }
void A_setting(PheView v, int id, int value)
	{
	switch (id)
		{
	case PHE_SET_SCRIPT: ph_eng_setting(v, PH_SET_SCRIPT, value); break;
	case PHE_SET_IMAGES: ph_eng_setting(v, PH_SET_IMAGES, value); break;
	case PHE_SET_FONTSCALE: ph_eng_setting(v, PH_SET_FONTSCALE, value); break;
	case PHE_SET_COOKIES: ph_eng_setting(v, PH_SET_COOKIES, value); break;
	default: break;		// desktop mode, DNT: not supported yet
		}
	}
int A_lock_pixels(PheView v, const unsigned int** px, int* w, int* h, int* stride)
	{
	// the engine's ph_eng_lock_pixels answers 1 = locked (the lock stays held until unlock), 0 = nothing to show (no lock held); the
	// plug-in interface (phewebengine.h) answers 0 = locked, non-zero = failed. Passing the engine's 1 through made the frontend treat
	// every successful lock as a failure and never unlock: the engine thread then blocked for good on its mutex.
	return ph_eng_lock_pixels(v, px, w, h, stride) ? 0 : -1;
	}
void A_unlock_pixels(PheView v) { ph_eng_unlock_pixels(v); }
// a box-filtered scaled copy of the view buffer for the tab grid
int A_snapshot(PheView v, unsigned int* dst, int w, int h, int stride)
	{
	const unsigned int* px; int sw, sh, ss;
	if (w <= 0 || h <= 0 || A_lock_pixels(v, &px, &sw, &sh, &ss) != 0)
		return -1;
	if (sw <= 0 || sh <= 0)
		{ A_unlock_pixels(v); return -1; }
	for (int y = 0; y < h; ++y)
		{
		unsigned int* d = (unsigned int*)((unsigned char*)dst + y * stride);
		const int y0 = y * sh / h, y1 = Max(y0 + 1, (y + 1) * sh / h);
		for (int x = 0; x < w; ++x)
			{
			const int x0 = x * sw / w, x1 = Max(x0 + 1, (x + 1) * sw / w);
			unsigned int a = 0, r = 0, g = 0, b = 0, n = 0;
			for (int yy = y0; yy < y1 && yy < sh; ++yy)
				{
				const unsigned int* s = (const unsigned int*)((const unsigned char*)px + yy * ss);
				for (int xx = x0; xx < x1 && xx < sw; ++xx)
					{
					const unsigned int p = s[xx];
					a += p >> 24; r += (p >> 16) & 255; g += (p >> 8) & 255; b += p & 255; ++n;
					}
				}
			d[x] = n ? ((a / n) << 24) | ((r / n) << 16) | ((g / n) << 8) | (b / n) : 0;
			}
		}
	A_unlock_pixels(v);
	return 0;
	}
void A_find(PheView, const unsigned short*, int, int) {}
void A_find_next(PheView, int) {}
void A_find_close(PheView) {}
void A_download_accept(PheView v, unsigned id, const unsigned short* path, int len) { ph_eng_download_accept(v, id, path, len); }
void A_download_cancel(PheView v, unsigned id) { ph_eng_download_cancel(v, id); }
void A_clear_data(int) {}
int A_get_connection(PheView v, PheConnection* out)
	{
	PhConnectionInfo con;
	if (out->size < sizeof(PheConnection) || ph_eng_get_connection(v, &con) != 0)
		return -1;
	out->security = SeamSecurity(con.security);
	out->cert_count = con.certCount;
	Mem::Copy(out->protocol, con.protocol, sizeof(out->protocol));
	Mem::Copy(out->cipher, con.cipher, sizeof(out->cipher));
	return 0;
	}
// PhEngineApi.h numbers the errors as phewebengine.h does
__ASSERT_COMPILE((TInt)PH_CERT_NO_ISSUER == (TInt)PHE_CERT_NO_ISSUER && (TInt)PH_CERT_EXPIRED == (TInt)PHE_CERT_EXPIRED);
__ASSERT_COMPILE((TInt)PH_CERT_SELF_SIGNED == (TInt)PHE_CERT_SELF_SIGNED && (TInt)PH_CERT_WRONG_HOST == (TInt)PHE_CERT_WRONG_HOST);
__ASSERT_COMPILE(sizeof(((PheConnection*)0)->protocol) == sizeof(((PhConnectionInfo*)0)->protocol));
__ASSERT_COMPILE(sizeof(((PheConnection*)0)->cipher) == sizeof(((PhConnectionInfo*)0)->cipher));
int A_get_certificate(PheView v, int index, unsigned char* der, int cap, int* error)
	{
	return ph_eng_get_certificate(v, index, der, cap, error);
	}

// What this engine does today: script (JavaScriptCore, CLoop or JIT), TLS 1.3 (OpenSSL under curl), the page's certificates, a snapshot for the
// tab grid, zoom (page scale + the meta viewport; the frontend pinches / double-taps), downloads. Not yet: find, private views, suspend, session state, reflow.
const unsigned KCaps = PHE_CAP_SCRIPT | PHE_CAP_TLS13 | PHE_CAP_SNAPSHOT | PHE_CAP_ZOOM | PHE_CAP_DOWNLOAD;

const PheWebEngineApi KApi =
	{
	sizeof(PheWebEngineApi), PHE_WEBENGINE_VERSION, "WebKit", "2.54.1", KCaps, 0,
	A_init, A_shutdown, A_set_useragent, A_set_iap, A_memory_pressure,
	A_new_view_id, A_view_create, A_view_destroy, A_view_resize, A_view_visible, A_view_suspend, A_view_save_state,
	A_load, A_cmd, A_get_state, A_get_str, A_poll, A_dialog_reply,
	A_scroll, A_zoom, A_pointer, A_key, A_text, A_setting,
	A_lock_pixels, A_unlock_pixels, A_snapshot,
	A_find, A_find_next, A_find_close,
	A_download_accept, A_download_cancel,
	A_clear_data,
	A_set_field, A_get_connection, A_get_certificate
	};

// ---- the ECom object ---------------------------------------------------------------------------------------------------------
class CWebKitEngine : public CPheWebEnginePlugin
	{
public:
	static CWebKitEngine* NewL() { return new (ELeave) CWebKitEngine; }
	const PheWebEngineApi* Api() { return &KApi; }
	};

const TImplementationProxy KImplementationTable[] =
	{
	IMPLEMENTATION_PROXY_ENTRY(0xE7016B10, CWebKitEngine::NewL)
	};

}	// namespace

extern "C" const PheWebEngineApi* PheWebEngineGetApi(unsigned aWanted)
	{
	return aWanted == PHE_WEBENGINE_VERSION ? &KApi : NULL;
	}

EXPORT_C const TImplementationProxy* ImplementationGroupProxy(TInt& aTableCount)
	{
	aTableCount = sizeof(KImplementationTable) / sizeof(TImplementationProxy);
	return KImplementationTable;
	}
