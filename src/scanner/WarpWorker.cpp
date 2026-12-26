#include "include/scanner/WarpWorker.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QRandomGenerator>
#include <QScopeGuard>
#include <QThread>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <limits>
#include <numeric>
#include <utility>

#ifndef Q_MOC_RUN
#include <core/gen/libcore.pb.h>
#endif

#include "include/api/RPC.h"
#include "include/configs/common/DnsTunnel.h"
#include "include/configs/generate.h"
#include "include/database/ProfilesRepo.h"
#include "include/global/Configs.hpp"
#include "include/scanner/IpListParse.h"
#include "include/scanner/ScanProfiles.h"
#include "include/scanner/WarpPresets.h"

namespace Scanner {
    namespace {
        // WireGuard probes in flight; discovery mostly waits on silent ports, so it sends more at once.
        constexpr int kWarpWorkerConcurrency = 32;
        constexpr int kWarpWorkerDiscoveryConcurrency = 48;
        // More MASQUE TLS handshakes at once lose answers.
        constexpr int kWarpWorkerMasqueConcurrency = 16;
        // Small calls, so the stop rule sees results as they arrive.
        constexpr int kWarpWorkerChunk = 32;
        constexpr int kWarpWorkerSpawnIntervalMs = 2;
        constexpr int kWarpWorkerHandshakeTimeoutMs = 1000;
        constexpr int kWarpWorkerDiscoveryAttempts = 1;
        constexpr int kWarpWorkerAttempts = 3;
        constexpr int kWarpWorkerDiscoveryAddresses = 12;
        constexpr int kWarpWorkerFallbackAddresses = 4;
        // The core dials MASQUE on 443 when the profile has no port.
        constexpr int kWarpWorkerMasqueDefaultPort = 443;
        constexpr int kWarpWorkerPerPrefix = 16;
        // A batch lasts as long as its slowest tunnel, and a failing one takes the whole data check bound.
        constexpr int kWarpWorkerDataBatch = 4;
        constexpr int kWarpWorkerDataTimeoutMs = 3000;
        // The slow pass: a handshake may take seconds, a lossy link needs a second try, and fewer TLS handshakes share it.
        constexpr int kWarpWorkerSlowHandshakeTimeoutMs = 3000;
        constexpr int kWarpWorkerSlowMasqueHandshakeTimeoutMs = 4000;
        constexpr int kWarpWorkerSlowAttempts = 2;
        constexpr int kWarpWorkerSlowMasqueConcurrency = 8;
        constexpr int kWarpWorkerSlowDiscoveryAddresses = 6;
        constexpr int kWarpWorkerSlowMasqueDiscoveryAddresses = 2;
        constexpr int kWarpWorkerSlowDataTimeoutMs = 8000;
        constexpr int kWarpWorkerSlowRecheck = 8;
        // A full scan that confirms nothing leaves the rest of the budget to the slow pass.
        constexpr qint64 kWarpWorkerSlowMinMs = 20000;
        constexpr qint64 kWarpWorkerSlowFallbackMinMs = 30000;
        // Saved endpoints kept per carrier, best first; the next search retests them before scanning.
        constexpr int kWarpWorkerCacheSize = 300;
        // A cache retest stops once this many usable endpoints are confirmed, as the old search did.
        constexpr int kWarpWorkerCacheStopAfter = 10;
        // A cache that confirms nothing usable within this long hands over to the full scan.
        constexpr qint64 kWarpWorkerCacheBudgetMs = 240000;
        // An IPv6 prefix wider than /120 cannot be exhausted; sample at most this many of its addresses per full scan.
        constexpr int kWarpWorkerV6SampleCap = 256;
        // A search's total; its cursor counts the seconds spent. A full scan of every range takes minutes, not seconds.
        constexpr quint64 kWarpWorkerBudgetSeconds = 1800;
        constexpr qint64 kWarpWorkerBudgetMs = qint64(kWarpWorkerBudgetSeconds) * 1000;
        constexpr int kWarpWorkerTickMs = 500;
        constexpr int kWarpWorkerMaxPools = 256;
        constexpr int kWarpWorkerNetworkCheckTimeoutMs = 3000;
        constexpr qint64 kWarpWorkerNetworkReuseMs = 10000;
        // Mirror the core's TunnelHandshakeTimeout and TunnelStartupTimeout.
        constexpr qint64 kWarpWorkerTunnelHandshakeMs = 10000;
        constexpr qint64 kWarpWorkerTunnelStartupMs = 5000;
        constexpr qint64 kWarpWorkerRpcSlackMs = 30000;

        const QStringList kWarpWorkerNetworkCheckTargets = {
            QStringLiteral("1.1.1.1:443"),
            QStringLiteral("8.8.8.8:443"),
            QStringLiteral("9.9.9.9:443"),
            QStringLiteral("223.5.5.5:443"),
            QStringLiteral("77.88.8.8:443"),
        };

        const QStringList kWarpWorkerNetworkCheckTargetsV6 = {
            QStringLiteral("[2606:4700:4700::1111]:443"),
            QStringLiteral("[2001:4860:4860::8888]:443"),
            QStringLiteral("[2620:fe::fe]:443"),
        };

        std::atomic<quint32> warpWorkerSessionCounter{0};

        QString warpWorkerText(const std::string &text) {
            return QString::fromStdString(text);
        }

        int warpWorkerClampTimeout(qint64 ms) {
            return static_cast<int>(std::min<qint64>(ms, std::numeric_limits<int>::max()));
        }

        qint64 warpWorkerNowMs() {
            using namespace std::chrono;
            return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
        }

        bool warpWorkerIsStopped(const QString &error) {
            return error.contains(QStringLiteral("scan stopped"));
        }

        bool warpWorkerIsAborted(const QString &error) {
            return error.contains(QStringLiteral("test aborted")) || error.contains(QStringLiteral("context canceled"));
        }

        // A colo is three letters; anything else from the core is dropped.
        QString warpWorkerNode(const QString &colo) {
            if (colo.size() != 3) return {};
            const bool letters = std::all_of(colo.cbegin(), colo.cend(), [](QChar c) { return c >= u'A' && c <= u'Z'; });
            return letters ? colo : QString();
        }

        bool warpWorkerIsIpv6(const QString &address) {
            return address.contains(QLatin1Char(':'));
        }

        // True for an address inside one of the eight 8.x WireGuard ranges.
        bool warpWorkerIs8Range(quint32 ipv4) {
            static const quint32 networks[] = {
                0x08067000u, 0x08224600u, 0x08229200u, 0x0823D300u,
                0x08277D00u, 0x0827CC00u, 0x0827D600u, 0x082F4500u,
            };
            return std::any_of(std::begin(networks), std::end(networks),
                               [ipv4](quint32 network) { return (ipv4 & 0xFFFFFF00u) == network; });
        }

        bool warpWorkerIs8Address(const QString &address) {
            bool ok = false;
            const quint32 ipv4 = QHostAddress(address).toIPv4Address(&ok);
            return ok && warpWorkerIs8Range(ipv4);
        }

        // The canonical host; "" for a range or anything else.
        QString warpWorkerHost(const QString &text) {
            const auto canonical = NormalizeCidr(text.trimmed());
            if (canonical.isEmpty() || !IsHostCidr(canonical)) return {};
            const auto slash = canonical.indexOf(QLatin1Char('/'));
            return slash < 0 ? canonical : canonical.left(slash);
        }

        Q_IPV6ADDR warpWorkerMaskV6(Q_IPV6ADDR bytes, int prefix) {
            for (int i = 0; i < 16; ++i) {
                const int keep = std::clamp(prefix - i * 8, 0, 8);
                bytes[i] = quint8(bytes[i] & quint8(0xFF << (8 - keep)));
            }
            return bytes;
        }

        std::shared_ptr<Configs::Profile> warpWorkerCopy(const std::shared_ptr<Configs::Profile> &base) {
            auto copy = Configs::ProfilesRepo::NewProfile(base->type);
            if (copy->outbound == nullptr || !copy->outbound->ParseFromJson(base->outbound->ExportToJson())) return nullptr;
            copy->id = base->id;
            copy->gid = base->gid;
            copy->name = base->name;
            copy->outbound->profile_id = base->outbound->profile_id;
            return copy;
        }

        std::shared_ptr<Configs::Profile> warpWorkerJunkCopy(const std::shared_ptr<Configs::Profile> &base) {
            auto copy = warpWorkerCopy(base);
            auto *wireguard = copy != nullptr ? copy->Wireguard() : nullptr;
            if (wireguard == nullptr) return nullptr;
            ApplyWarpJunk(*wireguard);
            return copy;
        }

        // MASQUE with http_version set to version; only 3 turns the HTTP/2 fallback off.
        std::shared_ptr<Configs::Profile> warpWorkerHttpCopy(const std::shared_ptr<Configs::Profile> &base, int version) {
            auto copy = warpWorkerCopy(base);
            auto *masque = copy != nullptr ? copy->Masque() : nullptr;
            if (masque == nullptr) return nullptr;
            masque->http_version = version;
            masque->disable_version_fallback = version == 3;
            return copy;
        }

        // "" when the profile cannot be built.
        QString warpWorkerProbeJson(const std::shared_ptr<Configs::Profile> &profile) {
            if (profile == nullptr) return {};
            QString error;
            const auto endpoint = WarpProbeEndpoint(*profile, &error);
            return endpoint.isEmpty() ? QString() : QJsonObject2QString(endpoint, true);
        }
    } // namespace

    WarpWorker::WarpWorker(int finderId, std::shared_ptr<Configs::Profile> base, QList<Configs::IpListEntry> seeds, ScanRunHooks hooks)
        : sessionId_(QStringLiteral("warp-%1-%2-%3")
                         .arg(finderId)
                         .arg(QDateTime::currentMSecsSinceEpoch())
                         .arg(warpWorkerSessionCounter.fetch_add(1))),
          hooks_(std::move(hooks)),
          seeds_(std::move(seeds)),
          base_(std::move(base)) {
        live_.running = true;
        live_.stage = ScanManager::tr("Preparing");
        live_.total = kWarpWorkerBudgetSeconds;
    }

    void WarpWorker::Start() {
        const auto self = shared_from_this();
        runOnNewThread([self] { self->run(); });
        runOnNewThread([self] { self->tickLoop(); });
    }

    void WarpWorker::RequestStop() {
        stop_.store(true);
        QMutexLocker locker(&mutex_);
        live_.stopping = true;
    }

    ScanLiveState WarpWorker::LiveState() const {
        QMutexLocker locker(&mutex_);
        auto state = live_;
        state.stopping = stop_.load();
        if (searching_.load()) state.tested = budgetCursor();
        return state;
    }

    void WarpWorker::SetNodeFilter(const NodeFilter &filter) {
        QMutexLocker locker(&mutex_);
        nodeFilter_ = filter;
    }

    NodeFilter WarpWorker::nodeFilter() const {
        QMutexLocker locker(&mutex_);
        return nodeFilter_;
    }

    void WarpWorker::run() {
        QString error;
        bool completed = false;
        try {
            error = execute(completed);
        } catch (const std::exception &ex) {
            error = QString::fromUtf8(ex.what());
        } catch (...) {
            error = ScanManager::tr("The scan stopped on an unexpected error");
        }
        // A pause cuts RPCs short, so their errors are artifacts.
        if (stop_.load() && !completed) error.clear();
        try {
            finishRun(completed, error);
        } catch (...) {
        }
        tickStop_.store(true);
        if (hooks_.finished) hooks_.finished();
        bool ok = false;
        API::defaultClient->StopScan(&ok, sessionId_);
    }

    // The budget runs down inside long probe calls too, so a ticker keeps the progress moving.
    void WarpWorker::tickLoop() {
        quint64 shown = std::numeric_limits<quint64>::max();
        while (!tickStop_.load()) {
            QThread::msleep(kWarpWorkerTickMs);
            if (tickStop_.load() || !searching_.load()) continue;
            if (const auto cursor = budgetCursor(); cursor != shown) {
                shown = cursor;
                notifyProgress();
            }
        }
    }

    QString WarpWorker::execute(bool &completed) {
        clockStartMs_ = warpWorkerNowMs();
        if (auto error = prepare(); !error.isEmpty() || stop_) return error;
        if (auto error = loadPools(); !error.isEmpty() || stop_) return error;

        // The budget starts here, so the IPv6 check costs none of it.
        clockStartMs_ = warpWorkerNowMs();
        searching_ = true;
        setTested(budgetCursor(), kWarpWorkerBudgetSeconds);
        {
            const auto endSearch = qScopeGuard([this] {
                searchMs_ = elapsedMs();
                searching_ = false;
            });
            if (auto error = search(); !error.isEmpty() || stop_) {
                if (!hits_.isEmpty()) saveCache();
                return error;
            }
        }
        if (!hits_.isEmpty()) saveCache();
        logOutcome();
        completed = true;
        return {};
    }

    QString WarpWorker::prepare() {
        setStage(ScanManager::tr("Preparing"));
        pushLog(ScanManager::tr("Checking the WARP profile"));
        if (base_ == nullptr) return ScanManager::tr("The scan has no WARP profile");
        carrier_ = WarpCarrier(*base_);
        QString error;
        const auto endpoint = WarpProbeEndpoint(*base_, &error);
        if (endpoint.isEmpty()) return error.isEmpty() ? ScanManager::tr("The WARP profile could not be built") : error;
        probeJson_ = QJsonObject2QString(endpoint, true);
        if (auto invalid = Configs::ValidateScanBase(base_); !invalid.isEmpty()) return invalid;
        testUrl_ = Configs::dataManager->settingsRepo->test_latency_url;
        loadCache();
        return {};
    }

    QString WarpWorker::cachePath() const {
        return QDir(Configs::GetBasePath()).absoluteFilePath(QStringLiteral("config/warp-endpoint-cache.json"));
    }

    // One file for both carriers, each with its own list: their ranges and ports differ.
    void WarpWorker::loadCache() {
        cache_.clear();
        QFile file(cachePath());
        if (!file.open(QIODevice::ReadOnly)) return;
        const auto document = QJsonDocument::fromJson(file.readAll());
        if (!document.isObject()) return;
        const auto entries = document.object().value(carrier_).toObject().value(QStringLiteral("endpoints")).toArray();
        QSet<QString> seen;
        for (const auto &value : entries) {
            const auto entry = value.toObject();
            const auto address = warpWorkerHost(entry.value(QStringLiteral("address")).toString());
            const int port = entry.value(QStringLiteral("port")).toInt();
            if (address.isEmpty() || port <= 0 || port > 65535) continue;
            const auto key = QStringLiteral("%1|%2").arg(address).arg(port);
            if (seen.contains(key)) continue;
            seen.insert(key);
            Candidate candidate;
            candidate.address = address;
            candidate.port = port;
            candidate.entryPort = port;
            candidate.handshakeMs = std::max(entry.value(QStringLiteral("latencyMs")).toInt(), 0);
            const int loss = entry.value(QStringLiteral("lossPct")).toInt(-1);
            if (loss >= 0 && loss <= 100) {
                candidate.sent = 100;
                candidate.answered = 100 - loss;
            }
            candidate.node = warpWorkerNode(entry.value(QStringLiteral("node")).toString());
            cache_ << candidate;
            if (cache_.size() >= kWarpWorkerCacheSize) break;
        }
        std::stable_sort(cache_.begin(), cache_.end(), &WarpWorker::better);
    }

    // Confirmed hits first (best first), then saved endpoints not proven dead this run, then the dead ones;
    // the list is cut at the cache size, so a full scan keeps the lowest-latency endpoints it confirmed.
    void WarpWorker::saveCache() {
        QSet<QString> failed = cacheFailed_;
        for (const auto &candidate : std::as_const(unconfirmed_))
            failed.insert(QStringLiteral("%1|%2").arg(candidate.address).arg(candidate.port));
        QList<Candidate> merged;
        QSet<QString> seen;
        const auto push = [&merged, &seen](const Candidate &candidate) {
            if (candidate.address.isEmpty() || candidate.port <= 0) return;
            const auto key = QStringLiteral("%1|%2").arg(candidate.address).arg(candidate.port);
            if (seen.contains(key)) return;
            seen.insert(key);
            merged << candidate;
        };
        QList<Candidate> alive;
        QList<Candidate> dead;
        for (const auto &hit : std::as_const(hits_)) alive << hit;
        for (const auto &candidate : std::as_const(cache_)) {
            (failed.contains(QStringLiteral("%1|%2").arg(candidate.address).arg(candidate.port)) ? dead : alive) << candidate;
        }
        // The saved 300 are the lowest-latency endpoints, best first; proven-dead ones only fill the tail.
        std::stable_sort(alive.begin(), alive.end(), &WarpWorker::better);
        std::stable_sort(dead.begin(), dead.end(), &WarpWorker::better);
        for (const auto &candidate : std::as_const(alive)) push(candidate);
        for (const auto &candidate : std::as_const(dead)) push(candidate);
        if (merged.size() > kWarpWorkerCacheSize) merged.resize(kWarpWorkerCacheSize);
        if (merged.isEmpty()) return;

        QJsonObject root;
        QFile existing(cachePath());
        if (existing.open(QIODevice::ReadOnly)) {
            const auto document = QJsonDocument::fromJson(existing.readAll());
            if (document.isObject()) root = document.object();
        }
        QJsonArray endpoints;
        for (const auto &candidate : std::as_const(merged)) {
            QJsonObject entry;
            entry.insert(QStringLiteral("address"), candidate.address);
            entry.insert(QStringLiteral("port"), candidate.port);
            entry.insert(QStringLiteral("latencyMs"), std::max(candidate.handshakeMs, 0));
            entry.insert(QStringLiteral("lossPct"), lossPct(candidate));
            entry.insert(QStringLiteral("node"), candidate.node);
            endpoints.append(entry);
        }
        QJsonObject carrier;
        carrier.insert(QStringLiteral("updated"), QDateTime::currentSecsSinceEpoch());
        carrier.insert(QStringLiteral("endpoints"), endpoints);
        root.insert(carrier_, carrier);
        root.insert(QStringLiteral("version"), 1);
        QDir().mkpath(QFileInfo(cachePath()).absolutePath());
        QSaveFile file(cachePath());
        if (!file.open(QIODevice::WriteOnly)) return;
        file.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
        if (file.commit()) {
            cache_ = merged;
            lastCacheSaveMs_ = elapsedMs();
            pushLog(ScanManager::tr("Saved %n endpoint(s) for the next search", nullptr, static_cast<int>(merged.size())));
        }
    }

    int WarpWorker::usableCount() const {
        const auto filter = nodeFilter();
        return static_cast<int>(std::count_if(hits_.cbegin(), hits_.cend(),
                                              [&filter](const Candidate &hit) { return NodePasses(filter, hit.node); }));
    }

    QList<WarpWorker::Pool> WarpWorker::buildPools(const QList<Configs::IpListEntry> &entries) const {
        const bool masque = carrier_ == QLatin1String("masque");
        auto *rng = QRandomGenerator::global();
        QList<Pool> pools;
        for (const auto &entry : entries) {
            auto cidr = entry.cidr.trimmed();
            if (!cidr.contains(QLatin1Char('/'))) cidr += warpWorkerIsIpv6(cidr) ? QStringLiteral("/128") : QStringLiteral("/32");
            const auto subnet = QHostAddress::parseSubnet(cidr);
            if (subnet.first.isNull() || subnet.second < 0) continue;
            const int prefix = subnet.second;
            const int port = entry.port > 0 && entry.port <= 65535 ? entry.port : 0;
            if (subnet.first.protocol() == QAbstractSocket::IPv6Protocol) {
                Pool pool;
                pool.v6 = true;
                pool.v6Net = warpWorkerMaskV6(subnet.first.toIPv6Address(), prefix);
                pool.v6Prefix = prefix;
                pool.port = port;
                pools << pool;
                continue;
            }
            const quint32 mask = prefix == 0 ? 0 : ~quint32(0) << (32 - prefix);
            const quint32 network = subnet.first.toIPv4Address() & mask;
            if (prefix > 24) {
                const quint32 size = quint32(1) << (32 - prefix);
                Pool pool;
                pool.port = port;
                pool.priority8 = warpWorkerIs8Range(network);
                pool.v4First = size > 2 ? network + 1 : network;
                pool.v4Count = size > 2 ? size - 2 : size;
                pools << pool;
                continue;
            }
            // Wider prefixes split into /24s; a very wide one gives a random subset.
            const quint32 blocks = quint32(1) << (24 - prefix);
            QList<quint32> picked;
            if (blocks <= quint32(kWarpWorkerMaxPools)) {
                for (quint32 i = 0; i < blocks; ++i) picked << i;
            } else {
                QSet<quint32> chosen;
                while (chosen.size() < kWarpWorkerMaxPools) chosen.insert(rng->bounded(blocks));
                picked = chosen.values();
                std::sort(picked.begin(), picked.end());
            }
            for (const quint32 block : picked) {
                Pool pool;
                pool.port = port;
                pool.priority8 = warpWorkerIs8Range(network + (block << 8));
                // .1 of a MASQUE /24 is a plain CDN edge.
                pool.v4First = network + (block << 8) + (masque ? 2 : 1);
                pool.v4Count = masque ? 253 : 254;
                pools << pool;
            }
        }
        if (pools.size() > kWarpWorkerMaxPools) {
            // Priority 8.x pools are never dropped by the cap; the rest is sampled.
            QList<Pool> kept;
            QList<Pool> rest;
            for (const auto &pool : pools) (pool.priority8 ? kept : rest) << pool;
            if (kept.size() < kWarpWorkerMaxPools && !rest.isEmpty()) {
                QList<qsizetype> indexes(rest.size());
                std::iota(indexes.begin(), indexes.end(), qsizetype(0));
                std::shuffle(indexes.begin(), indexes.end(), *rng);
                indexes.resize(std::min<qsizetype>(indexes.size(), kWarpWorkerMaxPools - kept.size()));
                std::sort(indexes.begin(), indexes.end());
                for (const auto index : indexes) kept << rest[index];
            }
            if (kept.size() > kWarpWorkerMaxPools) kept.resize(kWarpWorkerMaxPools);
            pools = kept;
        }
        return pools;
    }

    QString WarpWorker::loadPools() {
        if (seeds_.isEmpty()) return ScanManager::tr("The base IP list is empty");
        pools_ = buildPools(seeds_);
        if (pools_.isEmpty()) return ScanManager::tr("The base IP list holds no valid range");

        // IPv4 first: the IPv6 network check waits until IPv6 is actually needed, unless there is
        // nothing IPv4 to try (ranges, saved endpoints, or the profile's own endpoint).
        const auto own = warpWorkerHost(base_->outbound->GetAddress());
        const bool hasV4 = std::any_of(pools_.cbegin(), pools_.cend(), [](const Pool &pool) { return !pool.v6; }) ||
                           std::any_of(cache_.cbegin(), cache_.cend(), [](const Candidate &candidate) {
                               return !warpWorkerIsIpv6(candidate.address);
                           }) ||
                           (!own.isEmpty() && !warpWorkerIsIpv6(own));
        const bool hasV6 = std::any_of(pools_.cbegin(), pools_.cend(), [](const Pool &pool) { return pool.v6; });
        if (hasV6 && !hasV4 && !networkUp(true)) {
            if (stop_) return {};
            return ScanManager::tr("The base IP list holds only IPv6 ranges, and this network has no IPv6");
        }
        return {};
    }

    // IPv4 first: saved endpoints, then every IPv4 range. IPv6 (its saved endpoints, then its ranges)
    // is only touched when IPv4 confirmed nothing usable, so a working IPv4 search never spends time on it.
    QString WarpWorker::search() {
        const auto own = warpWorkerHost(base_->outbound->GetAddress());
        const auto hasFamily = [this, &own](bool v6) {
            if (std::any_of(pools_.cbegin(), pools_.cend(), [v6](const Pool &pool) { return pool.v6 == v6; })) return true;
            if (std::any_of(cache_.cbegin(), cache_.cend(),
                            [v6](const Candidate &candidate) { return warpWorkerIsIpv6(candidate.address) == v6; }))
                return true;
            return !own.isEmpty() && warpWorkerIsIpv6(own) == v6;
        };
        const bool hasV6 = hasFamily(true);
        // A list with nothing IPv4 to try starts on IPv6, as before.
        ipv6Phase_ = !hasFamily(false) && hasV6;

        // Port discovery first, so a cache retest already runs with the junk or HTTP/2 setting this network needs.
        QList<Target> seeds;
        if (ports_.isEmpty()) {
            if (auto error = discoverPorts(seeds); !error.isEmpty() || stop_) return error;
            discoveryDone_ = true;
        }
        if (hasSavedEndpoints()) {
            if (auto error = testSavedEndpoints(seeds); !error.isEmpty() || stop_) return error;
            if (usableCount() >= kWarpWorkerCacheStopAfter) return {};
            pushLog(ScanManager::tr("Fewer than %n saved endpoints work; scanning all ranges", nullptr, kWarpWorkerCacheStopAfter));
            seeds.clear();
        }
        if (!ipv6Phase_ && hasV6 && ipv6Allowed_) pushLog(ScanManager::tr("Scanning IPv4 ranges first"));
        if (auto error = searchPass(seeds); !error.isEmpty() || stop_) return error;
        if (usableCount() > 0) return {};

        bool goIpv6 = !ipv6Phase_ && hasV6 && ipv6Allowed_;
        if (goIpv6 && !networkUp(true)) {
            if (stop_) return {};
            dropIpv6(ScanManager::tr("This network has no IPv6; skipping the IPv6 ranges"));
            goIpv6 = false;
        }
        if (goIpv6) {
            pushLog(ScanManager::tr("No usable IPv4 endpoint; scanning IPv6 ranges"));
            ipv6Phase_ = true;
            // Discovery ran on IPv4 hosts only; run it again on IPv6 hosts, so ports and the junk or
            // HTTP/2 setting are settled for this family too. Ports IPv4 answered stay as a fallback
            // when no IPv6 host answers discovery.
            seeds.clear();
            if (auto error = discoverPorts(seeds); !error.isEmpty() || stop_) return error;
            discoveryDone_ = true;
            if (hasSavedEndpoints()) {
                if (auto error = testSavedEndpoints(seeds); !error.isEmpty() || stop_) return error;
                if (usableCount() >= kWarpWorkerCacheStopAfter) return {};
                pushLog(ScanManager::tr("Fewer than %n saved endpoints work; scanning all ranges", nullptr, kWarpWorkerCacheStopAfter));
                seeds.clear();
            }
            if (auto error = searchPass(seeds); !error.isEmpty() || stop_) return error;
        }
        if (!confirmedAddresses_.isEmpty() || budgetLeftMs() < kWarpWorkerSlowMinMs) return {};
        return slowPass();
    }

    bool WarpWorker::hasSavedEndpoints() const {
        return std::any_of(cache_.cbegin(), cache_.cend(), [this](const Candidate &candidate) {
            return warpWorkerIsIpv6(candidate.address) == ipv6Phase_;
        });
    }

    // This family's saved endpoints, with the discovery seeds and the profile's own endpoint in front.
    QString WarpWorker::testSavedEndpoints(const QList<Target> &seeds) {
        cachePhase_ = true;
        cachePhaseStartMs_ = elapsedMs();
        const auto done = qScopeGuard([this] { cachePhase_ = false; });
        setStage(ScanManager::tr("Testing saved endpoints"));
        // Saved 8.x endpoints first (lowest latency first), then the profile's own endpoint and the
        // discovery seeds, then the remaining saved endpoints by latency.
        QList<Candidate> saved8;
        QList<Candidate> savedRest;
        for (const auto &candidate : std::as_const(cache_)) {
            if (warpWorkerIsIpv6(candidate.address) != ipv6Phase_) continue;
            (warpWorkerIs8Address(candidate.address) ? saved8 : savedRest) << candidate;
        }
        std::stable_sort(saved8.begin(), saved8.end(), &WarpWorker::better);
        std::stable_sort(savedRest.begin(), savedRest.end(), &WarpWorker::better);
        QList<Target> targets;
        QSet<QString> queued;
        const auto push = [&targets, &queued](const QString &address, int port) {
            const auto key = QStringLiteral("%1|%2").arg(address).arg(port);
            if (queued.contains(key)) return;
            queued.insert(key);
            targets << Target{address, port};
        };
        for (const auto &candidate : std::as_const(saved8)) push(candidate.address, candidate.port);
        const auto own = warpWorkerHost(base_->outbound->GetAddress());
        int ownPort = base_->outbound->GetPort().toInt();
        if (ownPort <= 0 && isMasque()) ownPort = kWarpWorkerMasqueDefaultPort;
        if (!own.isEmpty() && ownPort > 0) push(own, ownPort);
        for (const auto &seed : seeds) push(seed.address, seed.port);
        for (const auto &candidate : std::as_const(savedRest)) push(candidate.address, candidate.port);
        pushLog(ScanManager::tr("Testing %n saved endpoint(s) first", nullptr, static_cast<int>(saved8.size() + savedRest.size())));
        return probeTargets(targets, false, nullptr);
    }

    // The profile's own endpoint joins round 1, checked with the settings discovery settled.
    // The full scan probes every address of this family's ranges (IPv6 prefixes are sampled, see the cap);
    // it ends when the ranges are exhausted, the budget runs out, or the user stops it.
    QString WarpWorker::searchPass(QList<Target> seeds) {
        // Ports found at the fast pace stay found; only the slow pass looks again when none answered.
        if (ports_.isEmpty() && (!discoveryDone_ || slow_)) {
            if (auto error = discoverPorts(seeds); !error.isEmpty() || stop_) return error;
            discoveryDone_ = true;
        }
        const auto own = warpWorkerHost(base_->outbound->GetAddress());
        int port = base_->outbound->GetPort().toInt();
        if (port <= 0 && isMasque()) port = kWarpWorkerMasqueDefaultPort;
        const bool seeded = std::any_of(seeds.cbegin(), seeds.cend(), [&own](const Target &target) { return target.address == own; });
        if (!own.isEmpty() && port > 0 && !seeded) seeds.prepend(Target{own, port});
        return sampleRounds(seeds);
    }

    // On a slow or lossy link the fast pace times out on endpoints that do work.
    QString WarpWorker::slowPass() {
        slow_ = true;
        pushLog(ScanManager::tr("Nothing confirmed yet; searching again with longer timeouts"));
        // Handshake winners whose data check failed or never ran go first.
        auto recheck = unconfirmed_;
        for (const auto &candidate : std::as_const(pending_)) {
            const bool known = std::any_of(recheck.cbegin(), recheck.cend(),
                                           [&candidate](const Candidate &other) { return other.address == candidate.address; });
            if (!known) recheck << candidate;
        }
        std::stable_sort(recheck.begin(), recheck.end(), &WarpWorker::better);
        if (recheck.size() > kWarpWorkerSlowRecheck) recheck.resize(kWarpWorkerSlowRecheck);
        pending_.clear();
        dataChecked_.clear();
        addPending(recheck);
        if (auto error = drainPending(); !error.isEmpty() || stop_) return error;
        return searchPass({});
    }

    QString WarpWorker::discoverPorts(QList<Target> &seeds) {
        const bool masque = isMasque();
        const auto &primary = masque ? WarpPresets::kMasquePorts : WarpPresets::kWireGuardPorts;
        // .1 of each /24 answers WireGuard; for MASQUE it is a plain CDN edge.
        QStringList addresses;
        if (slow_) {
            addresses = slowDiscoveryAddresses();
        } else {
            addresses = discoveryAddresses(kWarpWorkerDiscoveryAddresses, !masque);
            // Keep both families' hosts: the slow pass retries some of each.
            for (const auto &host : std::as_const(addresses))
                if (!discoveryHosts_.contains(host)) discoveryHosts_ << host;
        }
        if (addresses.isEmpty()) return {};
        const auto cross = [](const QStringList &hosts, const QList<int> &ports) {
            QList<Target> targets;
            for (const auto &host : hosts) {
                for (const int port : ports) targets << Target{host, port};
            }
            return targets;
        };

        setStage(ScanManager::tr("Finding ports"));
        pushLog(ScanManager::tr("Finding open ports on %n address(es)", nullptr, static_cast<int>(addresses.size())));
        const auto usual = cross(addresses, primary);
        QList<Candidate> found;
        if (auto error = probeTargets(usual, true, &found); !error.isEmpty() || stop_) return error;

        if (masque) {
            tryHttp2(usual, found);
            if (stop_) return {};
        } else {
            // Junk on the usual ports comes before the rarer ports: where plain WireGuard is blocked, it answers within seconds.
            if (auto error = tryJunk(usual, found); !error.isEmpty() || stop_) return error;
            // At the slow pace the rarer ports take two long waves each for plain and junk, so one address and only with room left.
            if (found.isEmpty() && !stopRuleMet() && (!slow_ || budgetLeftMs() >= kWarpWorkerSlowFallbackMinMs)) {
                QList<int> extra;
                for (const int port : WarpPresets::kWireGuardAllPorts) {
                    if (!primary.contains(port)) extra << port;
                }
                const auto rest = cross(addresses.mid(0, slow_ ? 1 : kWarpWorkerFallbackAddresses), extra);
                pushLog(ScanManager::tr("None of the usual ports answered; trying %n more", nullptr, static_cast<int>(extra.size())));
                if (auto error = probeTargets(rest, true, &found); !error.isEmpty() || stop_) return error;
                if (auto error = tryJunk(rest, found); !error.isEmpty() || stop_) return error;
            }
        }
        if (found.isEmpty()) return {};

        QHash<int, int> answers;
        for (const auto &candidate : found) answers[candidate.port] += 1;
        const auto rank = [&primary](int port) {
            const auto index = primary.indexOf(port);
            return index >= 0 ? index : primary.size() + WarpPresets::kWireGuardAllPorts.indexOf(port);
        };
        ports_ = answers.keys();
        std::sort(ports_.begin(), ports_.end(), [&](int a, int b) {
            if (answers.value(a) != answers.value(b)) return answers.value(a) > answers.value(b);
            return rank(a) < rank(b);
        });
        QStringList portTexts;
        for (const int port : ports_) portTexts << QString::number(port);
        pushLog(ScanManager::tr("Ports answering: %1").arg(portTexts.join(QStringLiteral(", "))));

        // Each address that answered opens round 1, on its best port.
        QSet<QString> seeded;
        for (const int port : ports_) {
            for (const auto &candidate : found) {
                if (candidate.port != port || seeded.contains(candidate.address)) continue;
                seeded.insert(candidate.address);
                seeds << Target{candidate.address, port};
            }
        }
        return {};
    }

    // The fast pass's first discovery addresses again (WireGuard's .1 anchors lead), alternating families so both get a try.
    QStringList WarpWorker::slowDiscoveryAddresses() const {
        const int count = isMasque() ? kWarpWorkerSlowMasqueDiscoveryAddresses : kWarpWorkerSlowDiscoveryAddresses;
        QStringList v4;
        QStringList v6;
        for (const auto &host : discoveryHosts_) {
            if (!warpWorkerIsIpv6(host)) v4 << host;
            else if (ipv6Allowed_) v6 << host;
        }
        QStringList picked;
        for (qsizetype i = 0; picked.size() < count && (i < v4.size() || i < v6.size()); ++i) {
            if (i < v4.size()) picked << v4[i];
            if (i < v6.size() && picked.size() < count) picked << v6[i];
        }
        return picked;
    }

    // Only for a profile without AmneziaWG of its own: an answer to Throne's junk switches the run to it.
    QString WarpWorker::tryJunk(const QList<Target> &targets, QList<Candidate> &found) {
        const auto *wireguard = base_->Wireguard();
        if (!found.isEmpty() || wireguard == nullptr || wireguard->enable_amnezia || stopRuleMet()) return {};
        const auto junk = warpWorkerJunkCopy(base_);
        const auto json = warpWorkerProbeJson(junk);
        if (json.isEmpty()) return {};
        pushLog(ScanManager::tr("Trying AmneziaWG junk"));
        const auto plain = std::exchange(probeJson_, json);
        if (auto error = probeTargets(targets, true, &found); !error.isEmpty() || stop_) return error;
        if (found.isEmpty()) {
            probeJson_ = plain;
            return {};
        }
        base_ = junk;
        junkMode_ = true;
        {
            QMutexLocker locker(&mutex_);
            live_.warpJunk = true;
        }
        pushLog(ScanManager::tr("Endpoints answer only with AmneziaWG junk; continuing with junk packets"));
        return {};
    }

    // An HTTP/3-only profile nothing answered: with the fallback on, HTTP/2 over TCP may get through where QUIC is blocked.
    void WarpWorker::tryHttp2(const QList<Target> &targets, QList<Candidate> &found) {
        const auto *masque = base_->Masque();
        if (!found.isEmpty() || masque == nullptr || masque->http_version == 2 || !masque->disable_version_fallback || stopRuleMet())
            return;
        const auto copy = warpWorkerHttpCopy(base_, 0);
        const auto json = warpWorkerProbeJson(copy);
        if (json.isEmpty()) return;
        pushLog(ScanManager::tr("Trying HTTP/2"));
        const auto http3 = std::exchange(probeJson_, json);
        const auto error = probeTargets(targets, true, &found);
        if (stop_) return;
        // A copy that cannot probe here (its ECH fetch needs a running instance) leaves the profile's own outcome.
        if (!error.isEmpty() || found.isEmpty()) {
            probeJson_ = http3;
            found.clear();
            return;
        }
        useHttp2(copy, json);
    }

    // The copy turns the HTTP/2 fallback on rather than forcing HTTP/2, so HTTP/3 stays in use wherever it works.
    void WarpWorker::useHttp2(const std::shared_ptr<Configs::Profile> &copy, const QString &json) {
        base_ = copy;
        probeJson_ = json;
        {
            QMutexLocker locker(&mutex_);
            live_.warpHttp2 = true;
        }
        pushLog(ScanManager::tr("HTTP/3 gets no answer here; continuing over HTTP/2"));
    }

    QString WarpWorker::sampleRounds(const QList<Target> &seeds) {
        // Non-8.x seeds (the profile's own endpoint) wait until the 8.x ranges are exhausted.
        QList<Target> heldSeeds;
        for (int round = 1;; ++round) {
            if (stop_ || stopRuleMet()) return {};
            QList<Target> targets;
            if (round == 1) {
                const bool priorityPending = std::any_of(pools_.cbegin(), pools_.cend(), [this](const Pool &pool) {
                    return pool.priority8 && !pool.exhausted && (slow_ || pool.v6 == ipv6Phase_);
                });
                for (const auto &seed : seeds) {
                    if (priorityPending && !warpWorkerIs8Address(seed.address)) heldSeeds << seed;
                    else targets << seed;
                }
            } else if (!heldSeeds.isEmpty()) {
                const bool priorityPending = std::any_of(pools_.cbegin(), pools_.cend(), [this](const Pool &pool) {
                    return pool.priority8 && !pool.exhausted && (slow_ || pool.v6 == ipv6Phase_);
                });
                if (!priorityPending) {
                    targets << heldSeeds;
                    heldSeeds.clear();
                }
            }
            targets << roundTargets();
            if (targets.isEmpty()) return {};
            setStage(ScanManager::tr("Searching ranges"));
            pushLog(ScanManager::tr("Round %1: probing %n address(es)", nullptr, static_cast<int>(targets.size())).arg(round));
            if (auto error = probeTargets(targets, false, nullptr); !error.isEmpty()) return error;
        }
    }

    QString WarpWorker::probeTargets(const QList<Target> &targets, bool discovery, QList<Candidate> *winners) {
        const int chunkSize = chunkFor(discovery);
        for (qsizetype offset = 0; offset < targets.size(); offset += chunkSize) {
            if (stop_ || stopRuleMet()) return {};
            auto chunk = targets.mid(offset, chunkSize);
            if (!ipv6Allowed_) {
                chunk.removeIf([](const Target &target) { return warpWorkerIsIpv6(target.address); });
            } else if (!slow_) {
                // IPv4 first: nothing of the other family is probed until its phase comes.
                chunk.removeIf([this](const Target &target) { return warpWorkerIsIpv6(target.address) != ipv6Phase_; });
            }
            if (chunk.isEmpty()) continue;
            const auto batch = probe(chunk, discovery);
            if (!batch.error.isEmpty()) return batch.error;
            if (batch.aborted) return {};
            if (auto error = guard(batch); !error.isEmpty()) return error;
            if (batch.answered > 0) answeredAny_ = true;
            if (cachePhase_) {
                for (const auto &failure : std::as_const(batch.failures))
                    cacheFailed_.insert(QStringLiteral("%1|%2").arg(failure.address).arg(failure.port));
            }
            if (winners != nullptr) *winners << batch.winners;
            if (!discovery) {
                addPending(batch.winners);
                if (auto error = drainPending(); !error.isEmpty()) return error;
            }
        }
        return {};
    }

    WarpWorker::ProbeBatch WarpWorker::probe(const QList<Target> &targets, bool discovery) {
        ProbeBatch batch;
        const int handshakeMs = handshakeTimeoutMs();
        // The last calls take fewer attempts, so a slow wave does not run far past the budget.
        const int attempts = static_cast<int>(std::clamp<qint64>((budgetLeftMs() - 1000) / handshakeMs, 1, attemptsFor(discovery)));
        libcore::ScanTargetSpec spec;
        spec.entries.reserve(static_cast<size_t>(targets.size()));
        for (const auto &target : targets) {
            libcore::ScanEntry entry;
            entry.cidr = target.address.toStdString();
            entry.port = target.port;
            spec.entries.push_back(std::move(entry));
        }
        spec.port_mode = "list";
        spec.shuffle = false;

        libcore::ScanWarpOptions warp;
        warp.enabled = true;
        warp.config_json = probeJson_.toStdString();
        warp.attempts = attempts;
        warp.timeout_ms = handshakeMs;

        const int concurrency = concurrencyFor(discovery);
        libcore::ScanProbeRequest request;
        request.session_id = sessionId_.toStdString();
        request.spec = std::move(spec);
        request.cursor = 0;
        request.max_targets = static_cast<int>(targets.size());
        request.concurrency = concurrency;
        request.spawn_interval_ms = kWarpWorkerSpawnIntervalMs;
        request.warp = std::move(warp);

        // The core bounds each target by attempts x timeout + 1 s.
        const qint64 rounds = (targets.size() + concurrency - 1) / concurrency;
        const qint64 timeout = rounds * (qint64(attempts) * handshakeMs + 1000) +
                               targets.size() * kWarpWorkerSpawnIntervalMs + kWarpWorkerRpcSlackMs;
        bool ok = false;
        QString coreError;
        const auto response = API::defaultClient->ScanProbe(&ok, request, &coreError, warpWorkerClampTimeout(timeout));
        const auto error = ok ? warpWorkerText(response.error.value()) : coreError;
        if (!ok || !error.isEmpty()) {
            if (warpWorkerIsStopped(error)) stop_.store(true);
            if (stop_) batch.aborted = true;
            else batch.error = error.isEmpty() ? ScanManager::tr("The core did not answer the probe request") : error;
            return batch;
        }
        for (const auto &item : response.results) {
            auto address = warpWorkerHost(warpWorkerText(item.address.value()));
            if (address.isEmpty()) address = warpWorkerText(item.address.value());
            const int entryPort = item.port.value();
            const int port = item.probe_port.value() > 0 ? item.probe_port.value() : entryPort;
            if (item.answered.value() > 0 || item.passed.value()) ++batch.answered;
            if (item.passed.value()) {
                batch.winners << Candidate{address, port, entryPort, item.sent.value(), item.answered.value(), item.handshake_ms.value()};
            } else if (item.local_failure.value()) {
                if (warpWorkerIsIpv6(address)) batch.v6LocalFailure = true;
                else batch.v4LocalFailure = true;
            } else {
                batch.failures << Target{address, entryPort};
            }
        }
        if (response.aborted.value()) {
            if (stop_) batch.aborted = true;
            else batch.error = ScanManager::tr("The core ended the scan session early");
        }
        return batch;
    }

    QString WarpWorker::guard(const ProbeBatch &batch) {
        // Without a default route every target fails locally, with no lost egress to report.
        if (batch.answered == 0 && batch.v4LocalFailure) return stop_ ? QString() : networkDownError();
        if (batch.v6LocalFailure && ipv6Allowed_) dropIpv6(ScanManager::tr("This host has no IPv6 route; skipping the IPv6 ranges"));
        if (batch.answered > 0 || batch.failures.isEmpty()) return {};
        const bool v6Only = std::all_of(batch.failures.cbegin(), batch.failures.cend(),
                                        [](const Target &target) { return warpWorkerIsIpv6(target.address); });
        if (v6Only) {
            if (ipv6Allowed_ && !networkUp(true) && !stop_)
                dropIpv6(ScanManager::tr("IPv6 is unreachable from this network; skipping the IPv6 ranges"));
        } else if (networkUpAtMs_ < 0 || elapsedMs() - networkUpAtMs_ >= kWarpWorkerNetworkReuseMs) {
            // Nothing answered: either nothing is here, or the network is gone.
            if (!networkUp(false)) return stop_ ? QString() : networkDownError();
            networkUpAtMs_ = elapsedMs();
        }
        return {};
    }

    void WarpWorker::addPending(const QList<Candidate> &winners) {
        for (const auto &winner : winners) {
            if (confirmedAddresses_.contains(winner.address) || dataChecked_.contains(winner.address)) continue;
            const auto it = std::find_if(pending_.begin(), pending_.end(),
                                         [&winner](const Candidate &candidate) { return candidate.address == winner.address; });
            if (it == pending_.end()) pending_ << winner;
            else if (better(winner, *it)) *it = winner;
        }
    }

    QString WarpWorker::drainPending() {
        while (!pending_.isEmpty()) {
            if (stop_ || stopRuleMet()) return {};
            std::stable_sort(pending_.begin(), pending_.end(), &WarpWorker::better);
            // With a full cache of better hits, a worse winner cannot enter it; skip its data check.
            // A node filter still checks everything: a worse endpoint may be the node asked for.
            if (!cachePhase_ && hits_.size() >= kWarpWorkerCacheSize && !nodeFilter().isActive()) {
                const auto threshold = hits_.at(kWarpWorkerCacheSize - 1);
                pending_.removeIf([&threshold](const Candidate &candidate) { return !better(candidate, threshold); });
                if (pending_.isEmpty()) return {};
            }
            const auto batch = pending_.mid(0, kWarpWorkerDataBatch);
            pending_.remove(0, batch.size());
            for (const auto &candidate : batch) dataChecked_.insert(candidate.address);
            QList<Candidate> confirmed;
            // A check cut short by a pause or an error still keeps what passed before it ended.
            const auto error = dataCheck(batch, confirmed);
            storeConfirmed(confirmed);
            if (!error.isEmpty()) return error;
            if (stop_) return {};
        }
        return {};
    }

    QString WarpWorker::dataCheck(const QList<Candidate> &batch, QList<Candidate> &confirmed) {
        if (batch.isEmpty()) return {};
        const auto restoreStage = qScopeGuard([this, previous = stage_] { setStage(previous); });
        setStage(ScanManager::tr("Checking data"));
        pushLog(ScanManager::tr("Checking data through %n endpoint(s)", nullptr, static_cast<int>(batch.size())));
        QList<Configs::ScanTestTarget> targets;
        targets.reserve(batch.size());
        for (const auto &candidate : batch) targets << Configs::ScanTestTarget{candidate.address, candidate.port};
        const auto build = Configs::BuildScanTestConfig(base_, targets);
        if (!build.error.isEmpty()) return build.error;
        if (build.build == nullptr || build.build->outboundTags.isEmpty()) return {};

        libcore::ScanURLTestRequest request;
        request.session_id = sessionId_.toStdString();
        libcore::TestReq req;
        for (const auto &tag : build.build->outboundTags) {
            req.outbound_tags.push_back(tag.toStdString());
            const int index = build.tag2target.value(tag, -1);
            const auto label = index >= 0 && index < batch.size() ? FormatTarget(batch[index].address, batch[index].port) : tag;
            request.target_labels.push_back(label.toStdString());
        }
        req.config = QJsonObject2QString(build.build->coreConfig, false).toStdString();
        req.use_default_outbound = false;
        if (build.build->isXrayNeeded) req.xray_config = QJsonObject2QString(build.build->xrayConfig, false).toStdString();
        req.need_xray = !req.xray_config.value().empty();
        for (const auto &xrayConfig : build.build->xrayFullConfigs) req.xray_full_configs.push_back(xrayConfig.toStdString());
        req.xray_outbound_dns_strategy = build.build->xrayDnsStrategy.toStdString();
        req.url = testUrl_.toStdString();
        const int requestMs = dataTimeoutMs();
        req.max_concurrency = static_cast<int>(batch.size());
        req.test_timeout_ms = requestMs;
        request.test = std::move(req);
        // One cold request: the latency stored is the handshake's, so a warm-up only costs time.
        request.warm_latency = false;
        request.trace_colo = true;

        // The whole batch runs at once, so one handshake, one request, one colo trace and one startup bound it.
        const qint64 timeout = kWarpWorkerTunnelHandshakeMs + 2 * qint64(requestMs) + kWarpWorkerTunnelStartupMs +
                               Configs::DnsTunnelStartupAllowanceMs(base_) + kWarpWorkerRpcSlackMs;
        bool ok = false;
        QString coreError;
        const auto response = API::defaultClient->ScanURLTest(&ok, request, &coreError, warpWorkerClampTimeout(timeout));
        if (!ok) {
            if (warpWorkerIsStopped(coreError)) stop_.store(true);
            if (stop_) return {};
            return coreError.isEmpty() ? ScanManager::tr("The core did not answer the data check") : coreError;
        }

        QSet<int> reported;
        bool aborted = false;
        for (const auto &item : response.results) {
            const int index = build.tag2target.value(warpWorkerText(item.outbound_tag.value()), -1);
            if (index < 0 || index >= batch.size() || reported.contains(index)) continue;
            reported.insert(index);
            const auto error = warpWorkerText(item.error.value());
            if (error.isEmpty()) {
                auto candidate = batch[index];
                candidate.node = warpWorkerNode(warpWorkerText(item.colo.value()));
                confirmed << candidate;
            } else if (warpWorkerIsAborted(error)) aborted = true;
            else unconfirmed_ << batch[index];
        }
        for (auto it = build.tag2target.cbegin(); it != build.tag2target.cend(); ++it) {
            if (!reported.contains(it.value())) aborted = true;
        }
        if (aborted && !stop_) return ScanManager::tr("The core ended the data check early");
        return {};
    }

    void WarpWorker::storeConfirmed(const QList<Candidate> &confirmed) {
        if (confirmed.isEmpty()) return;
        const qint64 now = elapsedMs();
        QList<Candidate> stamped;
        stamped.reserve(confirmed.size());
        for (auto candidate : confirmed) {
            confirmedAddresses_.insert(candidate.address);
            candidate.confirmedMs = now;
            stamped << candidate;
        }
        pushLog(ScanManager::tr("Confirmed %n endpoint(s)", nullptr, static_cast<int>(confirmed.size())));
        addHits(stamped);
    }

    void WarpWorker::addHits(const QList<Candidate> &confirmed) {
        for (const auto &candidate : confirmed) {
            const auto it = std::find_if(hits_.begin(), hits_.end(),
                                         [&candidate](const Candidate &hit) { return hit.address == candidate.address; });
            if (it == hits_.end()) {
                hits_ << candidate;
            } else if (better(candidate, *it)) {
                const qint64 firstMs = it->confirmedMs;
                *it = candidate;
                it->confirmedMs = firstMs;
            }
        }
        std::stable_sort(hits_.begin(), hits_.end(), &WarpWorker::better);
        QList<WarpHit> hits;
        hits.reserve(hits_.size());
        for (const auto &hit : std::as_const(hits_)) hits << hitOf(hit);
        {
            QMutexLocker locker(&mutex_);
            live_.found = static_cast<int>(hits.size());
            live_.hits = std::move(hits);
        }
        if (hooks_.results) hooks_.results();
        // A full scan runs for minutes; keep the saved list current in case the program is closed mid-scan.
        if (!cachePhase_ && hits_.size() >= 10 && (lastCacheSaveMs_ < 0 || elapsedMs() - lastCacheSaveMs_ >= 60000))
            saveCache();
    }

    // The filter can change mid-run, so hits outside it are counted out on every check.
    // A cache retest stops early once enough usable endpoints are confirmed; the full scan does not stop
    // on count or quiet, only on its budget (the ranges exhausting or the user stopping ends it sooner).
    bool WarpWorker::stopRuleMet() const {
        if (elapsedMs() >= kWarpWorkerBudgetMs) return true;
        if (!cachePhase_) return false;
        if (usableCount() >= kWarpWorkerCacheStopAfter) return true;
        return elapsedMs() - cachePhaseStartMs_ >= kWarpWorkerCacheBudgetMs;
    }
    qint64 WarpWorker::elapsedMs() const {
        return warpWorkerNowMs() - clockStartMs_.load();
    }

    // Seconds of the budget spent, kept below the total while the search runs.
    quint64 WarpWorker::budgetCursor() const {
        const qint64 spent = elapsedMs() / 1000;
        return static_cast<quint64>(std::clamp<qint64>(spent, 0, qint64(kWarpWorkerBudgetSeconds) - 1));
    }

    bool WarpWorker::networkUp(bool ipv6) {
        const auto restoreStage = qScopeGuard([this, previous = stage_] { setStage(previous); });
        setStage(ScanManager::tr("Checking network"));
        pushLog(ScanManager::tr("Checking the network"));
        bool ok = false;
        const bool up = API::defaultClient->ScanCheckNetwork(&ok, ipv6 ? kWarpWorkerNetworkCheckTargetsV6 : kWarpWorkerNetworkCheckTargets,
                                                             kWarpWorkerNetworkCheckTimeoutMs);
        return ok && up;
    }

    void WarpWorker::dropIpv6(const QString &why) {
        if (!ipv6Allowed_) return;
        ipv6Allowed_ = false;
        pools_.removeIf([](const Pool &pool) { return pool.v6; });
        pushLog(why);
    }

    QStringList WarpWorker::discoveryAddresses(int count, bool anchors) {
        QList<Pool *> eligible;
        for (auto &pool : pools_) {
            if (pool.port <= 0 && !pool.exhausted && pool.v6 == ipv6Phase_) eligible << &pool;
        }
        // Port discovery also starts on the 8.x ranges when they are in the list.
        const bool hasPriority = std::any_of(eligible.cbegin(), eligible.cend(),
                                             [](const Pool *pool) { return pool->priority8; });
        if (hasPriority) {
            eligible.removeIf([](const Pool *pool) { return !pool->priority8; });
        }
        QStringList addresses;
        if (anchors) {
            for (auto *pool : eligible) {
                if (addresses.size() >= count) break;
                if (pool->v6) continue;
                const auto anchor = QHostAddress(pool->v4First).toString();
                if (pool->used.contains(anchor)) continue;
                pool->used.insert(anchor);
                addresses << anchor;
            }
        }
        qsizetype idle = 0;
        for (qsizetype i = 0; addresses.size() < count && idle < eligible.size(); ++i) {
            const auto address = nextAddress(*eligible[i % eligible.size()]);
            if (address.isEmpty()) {
                ++idle;
                continue;
            }
            idle = 0;
            addresses << address;
        }
        return addresses;
    }

    QList<WarpWorker::Target> WarpWorker::roundTargets() {
        // The 8.x ranges scan to exhaustion before any other range is touched.
        const bool priorityPending = std::any_of(pools_.cbegin(), pools_.cend(), [this](const Pool &pool) {
            return pool.priority8 && !pool.exhausted && (slow_ || pool.v6 == ipv6Phase_);
        });
        QList<QList<Target>> perPool;
        for (auto &pool : pools_) {
            if (pool.exhausted || (pool.port <= 0 && ports_.isEmpty())) continue;
            if (!slow_ && pool.v6 != ipv6Phase_) continue;
            if (priorityPending && !pool.priority8) continue;
            QList<Target> picks;
            for (int i = 0; i < kWarpWorkerPerPrefix; ++i) {
                auto address = nextAddress(pool);
                if (address.isEmpty()) break;
                picks << Target{address, pool.port};
            }
            if (!picks.isEmpty()) perPool << picks;
        }
        // Interleaved across ranges; portless ones rotate through the ports found.
        QList<Target> targets;
        for (int i = 0; i < kWarpWorkerPerPrefix; ++i) {
            for (const auto &picks : perPool) {
                if (i >= picks.size()) continue;
                auto target = picks[i];
                if (target.port <= 0) target.port = ports_[portCursor_++ % ports_.size()];
                targets << target;
            }
        }
        return targets;
    }

    QString WarpWorker::nextAddress(Pool &pool) {
        if (pool.exhausted) return {};
        auto *rng = QRandomGenerator::global();
        const auto take = [&pool](const QString &address) {
            pool.used.insert(address);
            return address;
        };
        if (pool.v6 && pool.v6Prefix < 120) {
            if (pool.used.size() >= kWarpWorkerV6SampleCap) {
                pool.exhausted = true;
                return {};
            }
            auto bytes = pool.v6Net;
            for (int i = 0; i < 16; ++i) {
                const int keep = std::clamp(pool.v6Prefix - i * 8, 0, 8);
                if (keep == 8) continue;
                const auto mask = quint8(0xFF << (8 - keep));
                bytes[i] = quint8((bytes[i] & mask) | (quint8(rng->bounded(256)) & quint8(~mask)));
            }
            return take(QHostAddress(bytes).toString());
        }
        // At most 256 addresses: drawn without repeats.
        const quint32 count = pool.v6 ? quint32(1) << (128 - pool.v6Prefix) : pool.v4Count;
        const auto addressAt = [&pool](quint32 offset) {
            if (!pool.v6) return QHostAddress(pool.v4First + offset).toString();
            auto bytes = pool.v6Net;
            bytes[15] = quint8(bytes[15] | quint8(offset));
            return QHostAddress(bytes).toString();
        };
        if (quint32(pool.used.size()) >= count) {
            pool.exhausted = true;
            return {};
        }
        for (int tries = 0; tries < 64; ++tries) {
            const auto address = addressAt(rng->bounded(count));
            if (!pool.used.contains(address)) return take(address);
        }
        for (quint32 offset = 0; offset < count; ++offset) {
            const auto address = addressAt(offset);
            if (!pool.used.contains(address)) return take(address);
        }
        pool.exhausted = true;
        return {};
    }

    // The caller applies junk or HTTP/2 itself from LiveState().
    void WarpWorker::logOutcome() {
        if (!confirmedAddresses_.isEmpty()) {
            pushLog(ScanManager::tr("Found %n endpoint(s)", nullptr, static_cast<int>(confirmedAddresses_.size())));
            return;
        }
        QString line;
        if (!answeredAny_) line = ScanManager::tr("No endpoint answered the WARP handshake; this network may block it");
        else if (junkMode_) line = ScanManager::tr("Endpoints answered only with AmneziaWG junk, and no data flowed through them");
        else line = ScanManager::tr("Endpoints answered the handshake, but no data flowed through them");
        pushLog(line);
    }

    void WarpWorker::finishRun(bool completed, const QString &error) {
        // A stop ends on what was found too; an error speaks for itself.
        if (!completed && error.isEmpty()) pushLog(ScanManager::tr("Found %n endpoint(s)", nullptr, static_cast<int>(hits_.size())));
        finalized_.store(true);
        QMutexLocker locker(&mutex_);
        live_.running = false;
        live_.error = error;
        // The seconds the search took, not the whole budget.
        live_.tested = std::min<quint64>(kWarpWorkerBudgetSeconds, static_cast<quint64>((searchMs_ + 500) / 1000));
        live_.total = kWarpWorkerBudgetSeconds;
    }

    void WarpWorker::setStage(const QString &stage) {
        stage_ = stage;
        {
            QMutexLocker locker(&mutex_);
            if (live_.stage == stage) return;
            live_.stage = stage;
        }
        notifyProgress();
    }

    void WarpWorker::setTested(quint64 tested, quint64 total) {
        {
            QMutexLocker locker(&mutex_);
            live_.tested = tested;
            live_.total = total;
        }
        notifyProgress();
    }

    void WarpWorker::pushLog(const QString &line) {
        {
            QMutexLocker locker(&mutex_);
            live_.log << line;
            while (live_.log.size() > ScanManager::kLogLines) live_.log.removeFirst();
        }
        notifyProgress();
    }

    void WarpWorker::notifyProgress() const {
        if (hooks_.progress) hooks_.progress();
    }

    QString WarpWorker::networkDownError() {
        return ScanManager::tr("Network appears to be down");
    }

    int WarpWorker::concurrencyFor(bool discovery) const {
        if (isMasque()) return slow_ ? kWarpWorkerSlowMasqueConcurrency : kWarpWorkerMasqueConcurrency;
        return discovery && !slow_ ? kWarpWorkerDiscoveryConcurrency : kWarpWorkerConcurrency;
    }

    // Discovery calls hold two waves, so its usual targets go out at once; other calls stay small, so data checks start early.
    // A slow wave is long, so slow sampling calls hold one and the stop rule runs after each.
    int WarpWorker::chunkFor(bool discovery) const {
        if (discovery) return 2 * concurrencyFor(true);
        return slow_ ? concurrencyFor(false) : kWarpWorkerChunk;
    }

    int WarpWorker::attemptsFor(bool discovery) const {
        if (slow_) return kWarpWorkerSlowAttempts;
        return discovery ? kWarpWorkerDiscoveryAttempts : kWarpWorkerAttempts;
    }

    int WarpWorker::handshakeTimeoutMs() const {
        if (!slow_) return kWarpWorkerHandshakeTimeoutMs;
        return isMasque() ? kWarpWorkerSlowMasqueHandshakeTimeoutMs : kWarpWorkerSlowHandshakeTimeoutMs;
    }

    // A slow check near the end gets what is left of the budget, but never less than a fast one.
    int WarpWorker::dataTimeoutMs() const {
        if (!slow_) return kWarpWorkerDataTimeoutMs;
        return static_cast<int>(std::clamp<qint64>(budgetLeftMs(), kWarpWorkerDataTimeoutMs, kWarpWorkerSlowDataTimeoutMs));
    }

    qint64 WarpWorker::budgetLeftMs() const {
        return kWarpWorkerBudgetMs - elapsedMs();
    }

    bool WarpWorker::better(const Candidate &a, const Candidate &b) {
        const int lossA = std::max(lossPct(a), 0);
        const int lossB = std::max(lossPct(b), 0);
        if (lossA != lossB) return lossA < lossB;
        const int rttA = a.handshakeMs > 0 ? a.handshakeMs : std::numeric_limits<int>::max();
        const int rttB = b.handshakeMs > 0 ? b.handshakeMs : std::numeric_limits<int>::max();
        return rttA < rttB;
    }

    int WarpWorker::lossPct(const Candidate &candidate) {
        if (candidate.sent <= 0) return -1;
        return static_cast<int>(std::lround(100.0 * std::max(0, candidate.sent - candidate.answered) / candidate.sent));
    }

    WarpHit WarpWorker::hitOf(const Candidate &candidate) {
        WarpHit hit;
        hit.entry.cidr = candidate.address;
        hit.entry.port = candidate.port;
        hit.entry.latencyMs = std::max(candidate.handshakeMs, 0);
        hit.entry.lossPct = lossPct(candidate);
        hit.node = candidate.node;
        return hit;
    }
} // namespace Scanner
