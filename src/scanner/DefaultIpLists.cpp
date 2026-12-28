#include "include/scanner/DefaultIpLists.h"

#include "include/database/DatabaseManager.h"
#include "include/database/IpListsRepo.h"
#include "include/scanner/IpListParse.h"
#include "include/scanner/WarpPresets.h"

#include <QCryptographicHash>
#include <QFile>
#include <QSet>

#include <algorithm>

namespace {
    struct DefaultIpListSpec {
        QString name;
        QString seedResource;
        const QStringList *seedCidrs = nullptr;
    };

    QList<DefaultIpListSpec> defaultIpListSpecs() {
        using namespace Scanner::DefaultIpLists;
        return {
            {kWarpWireGuardName, {}, &Scanner::WarpPresets::kWireGuardRanges},
            {kWarpMasqueName, {}, &Scanner::WarpPresets::kMasqueEndpoints},
            {kIranResolversName, QStringLiteral(":/scanner/iran-resolvers.txt")},
            {kRussiaResolversName, QStringLiteral(":/scanner/russia-resolvers.txt")},
        };
    }

    int defaultIpListFind(const QString &name) {
        for (const auto &list : Configs::dataManager->ipListsRepo->GetAllIpLists()) {
            if (Scanner::DefaultIpLists::IsSeeded(*list, name)) return list->id;
        }
        return -1;
    }

    std::shared_ptr<Configs::IpList> defaultIpListBuild(const DefaultIpListSpec &spec) {
        auto list = Configs::IpListsRepo::NewIpList();
        list->name = spec.name;
        if (spec.seedCidrs != nullptr) {
            list->entries = Scanner::EntriesFromCidrs(*spec.seedCidrs, 0);
        } else {
            QFile file(spec.seedResource);
            if (!file.open(QIODevice::ReadOnly)) return nullptr;
            list->entries = Scanner::ParseIpListText(file.readAll()).entries;
        }
        if (list->entries.isEmpty()) return nullptr;
        list->entryCount = static_cast<int>(list->entries.size());
        list->entriesLoaded = true;
        return list;
    }

    // SHA-256 of the sorted "cidr|port" lines, so list order does not matter.
    QByteArray defaultIpListDigest(const QList<Configs::IpListEntry> &entries) {
        QStringList keys;
        keys.reserve(entries.size());
        for (const auto &entry : entries) keys << entry.cidr + QLatin1Char('|') + QString::number(entry.port);
        keys.sort();
        return QCryptographicHash::hash(keys.join(QLatin1Char('\n')).toUtf8(), QCryptographicHash::Sha256).toHex();
    }
} // namespace

namespace Scanner::DefaultIpLists {
    bool IsSeeded(const Configs::IpList &list, const QString &name) {
        return list.role == Configs::IpList::Role::User && list.name == name;
    }

    int Ensure(const QString &name) {
        if (const int id = defaultIpListFind(name); id >= 0) return id;
        for (const auto &spec : defaultIpListSpecs()) {
            if (spec.name != name) continue;
            auto list = defaultIpListBuild(spec);
            if (list == nullptr || !Configs::dataManager->ipListsRepo->AddIpList(list)) return -1;
            return list->id;
        }
        return -1;
    }

    int EnsureAll() {
        int created = 0;
        for (const auto &spec : defaultIpListSpecs()) {
            if (defaultIpListFind(spec.name) >= 0) continue;
            if (Ensure(spec.name) >= 0) ++created;
        }
        return created;
    }

    bool MigrateWarpMasqueRanges() {
        const int id = defaultIpListFind(kWarpMasqueName);
        if (id < 0) return true;
        static const QStringList covered = {
            QStringLiteral("162.159.198.1"), QStringLiteral("162.159.198.2"),
            QStringLiteral("162.159.199.1"), QStringLiteral("162.159.199.2"),
        };
        const auto entries = Configs::dataManager->ipListsRepo->GetEntries(id);
        const auto contains = [&entries](const Configs::IpListEntry &wanted) {
            return std::any_of(entries.cbegin(), entries.cend(), [&wanted](const Configs::IpListEntry &entry) {
                return entry.cidr == wanted.cidr && entry.port == wanted.port;
            });
        };
        QList<Configs::IpListEntry> ranges;
        for (const auto &range : Scanner::EntriesFromCidrs({QStringLiteral("162.159.198.0/24"), QStringLiteral("162.159.199.0/24")}, 0)) {
            if (!contains(range)) ranges << range;
        }

        QList<Configs::IpListEntry> migrated;
        migrated.reserve(entries.size() + ranges.size());
        bool placed = false;
        bool changed = !ranges.isEmpty();
        for (const auto &entry : entries) {
            // Only the seeded portless hosts: an entry with its own port is not covered by a portless range.
            if (entry.port == 0 && covered.contains(entry.cidr)) {
                // The ranges take the first seed's place, so a migrated list reads like a fresh seed.
                if (!placed) migrated << ranges;
                placed = true;
                changed = true;
                continue;
            }
            migrated << entry;
        }
        if (!changed) return true;
        if (!placed) migrated << ranges;
        return Configs::dataManager->ipListsRepo->ReplaceEntries(id, migrated);
    }

    bool MigrateListSeedsNov2026() {
        struct OldSeed {
            QString name;
            qsizetype count;
            QByteArray digest;
        };
        // Frozen: the seeds shipped before 2026-11-24, the resolver lists as the size and digest of their files then.
        const QList<Configs::IpListEntry> oldWireGuard = Scanner::EntriesFromCidrs(
            {QStringLiteral("162.159.192.0/24"), QStringLiteral("162.159.195.0/24"), QStringLiteral("188.114.96.0/22"),
             QStringLiteral("2606:4700:d0::/64"), QStringLiteral("2606:4700:d1::/64")},
            0);
        const QList<OldSeed> oldSeeds = {
            {kWarpWireGuardName, oldWireGuard.size(), defaultIpListDigest(oldWireGuard)},
            {kIranResolversName, 7864, QByteArrayLiteral("0ae3da1934296b6e606414afe5414905872e1ec5ff297aa32d464fcc4568ffcb")},
            {kRussiaResolversName, 958, QByteArrayLiteral("95373b977b4129332184af6666c877e263c7aeae923e80f9e74a5a165885f78c")},
        };
        bool ok = true;
        for (const auto &seed : oldSeeds) {
            const int id = defaultIpListFind(seed.name);
            if (id < 0) continue;
            const auto entries = Configs::dataManager->ipListsRepo->GetEntries(id);
            if (entries.size() != seed.count || defaultIpListDigest(entries) != seed.digest) continue;
            for (const auto &spec : defaultIpListSpecs()) {
                if (spec.name != seed.name) continue;
                const auto fresh = defaultIpListBuild(spec);
                if (fresh == nullptr || !Configs::dataManager->ipListsRepo->ReplaceEntries(id, fresh->entries)) ok = false;
            }
        }
        return ok;
    }

    bool MigrateWarpWireGuard8Ranges() {
        const int id = defaultIpListFind(kWarpWireGuardName);
        if (id < 0) return true;
        const auto entries = Configs::dataManager->ipListsRepo->GetEntries(id);
        const auto seed = Scanner::EntriesFromCidrs(Scanner::WarpPresets::kWireGuardRanges, 0);
        const auto keyOf = [](const Configs::IpListEntry &entry) {
            return entry.cidr + QLatin1Char('|') + QString::number(entry.port);
        };
        QSet<QString> seedKeys;
        for (const auto &entry : seed) seedKeys.insert(keyOf(entry));
        QList<Configs::IpListEntry> migrated;
        QSet<QString> seen;
        // Seed ranges first, in seed order (8.x leads); a portless seed entry already present is reused as-is.
        for (const auto &wanted : seed) {
            const auto it = std::find_if(entries.cbegin(), entries.cend(), [&](const Configs::IpListEntry &entry) {
                return keyOf(entry) == keyOf(wanted);
            });
            const auto &entry = it == entries.cend() ? wanted : *it;
            if (!seen.contains(keyOf(entry))) {
                seen.insert(keyOf(entry));
                migrated << entry;
            }
        }
        // Custom entries keep their relative order; exact duplicates collapse.
        for (const auto &entry : entries) {
            if (seedKeys.contains(keyOf(entry)) || seen.contains(keyOf(entry))) continue;
            seen.insert(keyOf(entry));
            migrated << entry;
        }
        if (migrated.size() == entries.size()) {
            bool same = true;
            for (qsizetype i = 0; i < migrated.size(); ++i) {
                if (keyOf(migrated[i]) != keyOf(entries[i])) { same = false; break; }
            }
            if (same) return true;
        }
        return Configs::dataManager->ipListsRepo->ReplaceEntries(id, migrated);
    }

    bool MigrateWarpWireGuardOnly8Ranges() {
        const int id = defaultIpListFind(kWarpWireGuardName);
        if (id < 0) return true;
        const auto entries = Configs::dataManager->ipListsRepo->GetEntries(id);
        const auto seed = Scanner::EntriesFromCidrs(Scanner::WarpPresets::kWireGuardRanges, 0);
        // Retired seeds, normalised the same way stored entries were, so the match is exact.
        QSet<QString> retired;
        for (const auto &entry : Scanner::EntriesFromCidrs(
                 {QStringLiteral("162.159.192.0/24"), QStringLiteral("162.159.193.0/24"),
                  QStringLiteral("162.159.195.0/24"), QStringLiteral("188.114.96.0/22"),
                  QStringLiteral("2606:4700:d0::/64"), QStringLiteral("2606:4700:d1::/64")},
                 0)) {
            retired.insert(entry.cidr);
        }
        const auto keyOf = [](const Configs::IpListEntry &entry) {
            return entry.cidr + QLatin1Char('|') + QString::number(entry.port);
        };
        QSet<QString> seedKeys;
        for (const auto &entry : seed) seedKeys.insert(keyOf(entry));
        QList<Configs::IpListEntry> migrated;
        QSet<QString> seen;
        // The 8.x seed first, in seed order; a portless seed entry already present is reused as-is.
        for (const auto &wanted : seed) {
            const auto it = std::find_if(entries.cbegin(), entries.cend(), [&](const Configs::IpListEntry &entry) {
                return keyOf(entry) == keyOf(wanted);
            });
            const auto &entry = it == entries.cend() ? wanted : *it;
            if (!seen.contains(keyOf(entry))) {
                seen.insert(keyOf(entry));
                migrated << entry;
            }
        }
        // Custom entries keep their relative order; retired ranges go, exact duplicates collapse.
        for (const auto &entry : entries) {
            if (retired.contains(entry.cidr)) continue;
            if (seedKeys.contains(keyOf(entry)) || seen.contains(keyOf(entry))) continue;
            seen.insert(keyOf(entry));
            migrated << entry;
        }
        if (migrated.size() == entries.size()) {
            bool same = true;
            for (qsizetype i = 0; i < migrated.size(); ++i) {
                if (keyOf(migrated[i]) != keyOf(entries[i])) { same = false; break; }
            }
            if (same) return true;
        }
        return Configs::dataManager->ipListsRepo->ReplaceEntries(id, migrated);
    }
} // namespace Scanner::DefaultIpLists
