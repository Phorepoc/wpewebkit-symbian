// Copyright The Phorepoc Authors
// SPDX-License-Identifier: BSD-2-Clause

/*
 * PhTrustSymbian.cpp -- see the header. The authorities are read once and kept as an OpenSSL store that every TLS context
 * shares, until the user changes something: curl would read and parse the bundle (118 certificates) for each connection.
 */
#include "config.h"
#include "PhTrustSymbian.h"

#include "CertificateInfo.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <stdio.h>
#include <string.h>
#include <wtf/HashMap.h>
#include <wtf/Lock.h>
#include <wtf/MainThread.h>
#include <wtf/NeverDestroyed.h>
#include <wtf/text/MakeString.h>
#include <wtf/text/StringHash.h>

namespace WebCore {

static Lock trustLock;
static PhTrustSerial trustSerial;
static PhTrustChanges trustChanges;
static X509_STORE* trustStore;
static int trustStoreSerial;

void phTrustSource(PhTrustSerial serial, PhTrustChanges changes)
{
    Locker locker { trustLock };
    trustSerial = serial;
    trustChanges = changes;
}

// The certificate store's answer, little-endian: u32 version (1), u32 serial, u32 n, n * SHA-1 of a certificate of the bundle
// that is switched off, u32 m, m * (u32 length, DER) of the certificates the user added.
class TrustChanges {
public:
    bool parse(Vector<uint8_t>&& answer)
    {
        m_answer = WTF::move(answer);
        m_at = 0;
        m_off.clear();
        m_added.clear();
        auto version = word();
        auto serial = word();
        auto off = word();
        if (!version || *version != 1 || !serial || !off)
            return false;
        for (uint32_t i = 0; i < *off; ++i) {
            auto hash = bytes(hashLength);
            if (!hash)
                return false;
            m_off.constructAndAppend(*hash);   // (append(span) would add its bytes)
        }
        auto added = word();
        if (!added)
            return false;
        for (uint32_t i = 0; i < *added; ++i) {
            auto length = word();
            if (!length || !*length)
                return false;
            auto der = bytes(*length);
            if (!der)
                return false;
            m_added.constructAndAppend(*der);
        }
        return m_at == m_answer.size();
    }
    // a certificate whose hash cannot be taken may be one that is switched off
    bool isOff(const X509* certificate) const
    {
        if (m_off.isEmpty())
            return false;
        unsigned char hash[EVP_MAX_MD_SIZE];
        unsigned length = 0;
        if (!X509_digest(certificate, EVP_sha1(), hash, &length) || length != hashLength)
            return true;
        return m_off.containsIf([&](auto& off) { return !memcmp(off.data(), hash, hashLength); });
    }
    const Vector<std::span<const uint8_t>>& added() const { return m_added; }

private:
    static constexpr size_t hashLength = 20;

    std::optional<std::span<const uint8_t>> bytes(size_t length)
    {
        if (length > m_answer.size() - m_at)
            return std::nullopt;
        auto part = m_answer.span().subspan(m_at, length);
        m_at += length;
        return part;
    }
    std::optional<uint32_t> word()
    {
        auto part = bytes(4);
        if (!part)
            return std::nullopt;
        return (*part)[0] | (*part)[1] << 8 | (*part)[2] << 16 | static_cast<uint32_t>((*part)[3]) << 24;
    }

    Vector<uint8_t> m_answer;
    size_t m_at { 0 };
    Vector<std::span<const uint8_t>> m_off, m_added;
};

static Vector<uint8_t> readBundle()
{
    // a newer list on the phone's own drive comes before the image's
    FILE* f = fopen("c:/resource/ssl/ca-bundle.crt", "rb");
    if (!f)
        f = fopen("z:/resource/ssl/ca-bundle.crt", "rb");
    Vector<uint8_t> text;
    if (!f)
        return text;
    long size = fseek(f, 0, SEEK_END) ? 0 : ftell(f);
    if (size > 0 && !fseek(f, 0, SEEK_SET)) {
        text.grow(size);
        if (fread(text.mutableSpan().data(), 1, size, f) != static_cast<size_t>(size))
            text.clear();
    }
    fclose(f);
    return text;
}

static X509_STORE* makeStore(const TrustChanges& changes)
{
    Vector<uint8_t> text = readBundle();
    X509_STORE* store = X509_STORE_new();
    if (!store)
        return nullptr;
    int count = 0, added = 0;
    if (!text.isEmpty()) {
        BIO* in = BIO_new_mem_buf(text.span().data(), text.size());
        while (X509* certificate = in ? PEM_read_bio_X509(in, nullptr, nullptr, nullptr) : nullptr) {
            if (!changes.isOff(certificate) && X509_STORE_add_cert(store, certificate))
                ++count;
            X509_free(certificate);
        }
        BIO_free(in);
    }
    for (auto& der : changes.added()) {
        const unsigned char* at = der.data();
        X509* certificate = d2i_X509(nullptr, &at, der.size());
        if (certificate && X509_STORE_add_cert(store, certificate))
            ++added;
        X509_free(certificate);
    }
    if (added)   // the user may trust an authority below a root
        X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN);
    ERR_clear_error();   // the end of the bundle is an "error" to the PEM reader
    printf("curl: certificate authorities: %d of the system, %d of the user\n", count, added);
    if (!count && !added) {
        X509_STORE_free(store);
        return nullptr;
    }
    return store;
}

bool phTrustApply(void* sslCtx)
{
    Locker locker { trustLock };
    int serial = trustSerial ? trustSerial() : 0;
    if (!trustStore || serial != trustStoreSerial) {
        TrustChanges changes;
        if (serial & 1) {
            Vector<uint8_t> answer;
            int error = trustChanges([](void* context, const uint8_t* data, int length) {
                static_cast<Vector<uint8_t>*>(context)->append(std::span { data, static_cast<size_t>(length) });
            }, &answer, &serial);
            if (error || !changes.parse(WTF::move(answer))) {
                printf("curl: the user's certificate settings could not be read (%d)\n", error);
                return false;
            }
        }
        X509_STORE* fresh = makeStore(changes);
        if (!fresh)
            return false;
        X509_STORE_free(trustStore);   // the contexts that use it hold it
        trustStore = fresh;
        trustStoreSerial = serial;
    }
    SSL_CTX_set1_cert_store(static_cast<SSL_CTX*>(sslCtx), trustStore);
    return true;
}

CString phTrustKey()
{
    Locker locker { trustLock };
    return makeString("authorities-"_s, trustSerial ? trustSerial() : 0).utf8();
}

static PhCertificateError errorOf(int verifyError)
{
    switch (verifyError) {
    case X509_V_OK:   // OpenSSL had nothing against it: curl refused the name
    case X509_V_ERR_HOSTNAME_MISMATCH:
    case X509_V_ERR_IP_ADDRESS_MISMATCH:
        return PhCertificateError::WrongHost;
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
    case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
    case X509_V_ERR_CERT_UNTRUSTED:
        return PhCertificateError::NoIssuer;
    case X509_V_ERR_CERT_SIGNATURE_FAILURE:
    case X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE:
        return PhCertificateError::Signature;
    case X509_V_ERR_CERT_NOT_YET_VALID:
        return PhCertificateError::NotYetValid;
    case X509_V_ERR_CERT_HAS_EXPIRED:
        return PhCertificateError::Expired;
    case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
    case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
        return PhCertificateError::SelfSigned;
    case X509_V_ERR_CERT_REVOKED:
        return PhCertificateError::Revoked;
    default:
        return PhCertificateError::Unknown;
    }
}

Vector<PhCertificate> phCertificates(const CertificateInfo& info, bool refused)
{
    Vector<PhCertificate> result;
    auto error = refused ? errorOf(info.verificationError()) : PhCertificateError::None;
    std::optional<size_t> outOfDate;
    for (auto& pem : info.certificateChain()) {
        BIO* in = BIO_new_mem_buf(pem.span().data(), pem.size());
        X509* certificate = in ? PEM_read_bio_X509(in, nullptr, nullptr, nullptr) : nullptr;
        BIO_free(in);
        if (!certificate)
            continue;
        int length = i2d_X509(certificate, nullptr);
        if (length > 0) {
            PhCertificate entry;
            entry.der.grow(length);
            unsigned char* at = entry.der.mutableSpan().data();
            i2d_X509(certificate, &at);
            if (!outOfDate && ((error == PhCertificateError::Expired && X509_cmp_current_time(X509_get0_notAfter(certificate)) < 0)
                || (error == PhCertificateError::NotYetValid && X509_cmp_current_time(X509_get0_notBefore(certificate)) > 0)))
                outOfDate = result.size();
            result.append(WTF::move(entry));
        }
        X509_free(certificate);
    }
    ERR_clear_error();
    if (error == PhCertificateError::None || result.isEmpty())
        return result;
    // the chain says what is wrong, not with which certificate: a missing or untrusted issuer is the last one's
    size_t which = 0;
    if (outOfDate)
        which = *outOfDate;
    else if (error == PhCertificateError::NoIssuer || error == PhCertificateError::SelfSigned)
        which = result.size() - 1;
    result[which].error = error;
    return result;
}

static HashMap<String, PhConnection>& connections()
{
    static NeverDestroyed<HashMap<String, PhConnection>> map;
    return map;
}

void phNoteConnection(const URL& url, PhConnection&& connection)
{
    ASSERT(isMainThread());
    connections().set(url.protocolHostAndPort(), WTF::move(connection));
}

PhConnection phConnectionOf(const URL& url)
{
    ASSERT(isMainThread());
    return connections().get(url.protocolHostAndPort());
}

static String refusedServer;
static Vector<PhCertificate>& refusedCertificates()
{
    static NeverDestroyed<Vector<PhCertificate>> certificates;
    return certificates;
}

void phNoteRefused(const URL& url, Vector<PhCertificate>&& certificates)
{
    ASSERT(isMainThread());
    refusedServer = url.protocolHostAndPort();
    refusedCertificates() = WTF::move(certificates);
}

Vector<PhCertificate> phTakeRefused(const URL& url)
{
    ASSERT(isMainThread());
    if (url.protocolHostAndPort() != refusedServer)
        return { };
    refusedServer = String();
    return std::exchange(refusedCertificates(), { });
}

} // namespace WebCore
