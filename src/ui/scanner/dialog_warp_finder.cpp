#include "include/ui/scanner/dialog_warp_finder.h"

#include <climits>
#include <QDateTime>
#include <QDialogButtonBox>
#include <QMessageBox>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QScopedValueRollback>
#include <QScreen>
#include <QStyle>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <limits>
#include <utility>

#include "include/configs/EndpointOverride.h"
#include "include/database/DatabaseManager.h"
#include "include/database/GroupsRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/entities/Group.h"
#include "include/engine/EngineEvents.h"
#include "include/engine/EngineHost.h"
#include "include/engine/tests/TestRunner.h"
#include "include/scanner/ScanProfiles.h"
#include "include/database/SettingsRepo.h"
#include "include/database/entities/Profile.h"
#include "include/global/Utils.hpp"
#include "include/scanner/ScanManager.h"
#include "include/ui/scanner/IpEntriesModel.h"
#include "include/ui/setting/ThemeManager.hpp"
#include "include/ui/widget/ElidingLabel.hpp"

namespace {
    constexpr int kWarpFinderRefreshMs = 150;
    constexpr int kWarpFinderKeyRole = Qt::UserRole;

    enum WarpFinderColumn {
        kWarpFinderCheckColumn,
        kWarpFinderEndpointColumn,
        kWarpFinderNodeColumn,
        kWarpFinderLatencyColumn,
        kWarpFinderLossColumn,
        kWarpFinderColumnCount
    };

    // The theme's overlay sheet matches on the property, so a change needs a repolish.
    void warpFinderSetColorRole(QWidget *widget, const QString &role) {
        if (widget->property("colorRole").toString() == role) return;
        widget->setProperty("colorRole", role);
        widget->style()->unpolish(widget);
        widget->style()->polish(widget);
    }

    QString warpFinderKey(const Configs::IpListEntry &entry) {
        return QStringLiteral("%1|%2").arg(entry.cidr).arg(entry.port);
    }

    bool warpFinderSameHits(const QList<Scanner::WarpHit> &a, const QList<Scanner::WarpHit> &b) {
        return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](const Scanner::WarpHit &x, const Scanner::WarpHit &y) {
            return x.entry.cidr == y.entry.cidr && x.entry.port == y.entry.port && x.entry.latencyMs == y.entry.latencyMs &&
                   x.entry.lossPct == y.entry.lossPct && x.node == y.node;
        });
    }

    int warpFinderUsable(const QList<Scanner::WarpHit> &hits, const Scanner::NodeFilter &filter) {
        return static_cast<int>(std::count_if(hits.cbegin(), hits.cend(),
                                              [&filter](const Scanner::WarpHit &hit) { return Scanner::NodePasses(filter, hit.node); }));
    }
}

DialogWarpFinder::DialogWarpFinder(std::shared_ptr<Configs::Profile> base_, const QString &overrideOrigin_, QWidget *parent)
    : QDialog(parent), base(std::move(base_)), overrideOrigin(overrideOrigin_) {
    setWindowTitle(tr("Find WARP endpoint"));
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowModality(Qt::WindowModal);

    auto *layout = new QVBoxLayout(this);

    statusLabel = new QLabel(this);
    statusLabel->setWordWrap(true);
    statusLabel->setTextFormat(Qt::PlainText);
    layout->addWidget(statusLabel);

    detailLabel = new ElidingLabel(this);
    detailLabel->setProperty("colorRole", QStringLiteral("muted"));
    detailLabel->hide();
    layout->addWidget(detailLabel);

    progressRow = new QWidget(this);
    auto *progressLayout = new QHBoxLayout(progressRow);
    progressLayout->setContentsMargins(0, 0, 0, 0);
    progressBar = new QProgressBar(progressRow);
    progressBar->setTextVisible(true);
    foundLabel = new QLabel(progressRow);
    progressLayout->addWidget(progressBar, 1);
    progressLayout->addWidget(foundLabel);
    layout->addWidget(progressRow);

    noticeLabel = new QLabel(this);
    noticeLabel->setWordWrap(true);
    noticeLabel->setTextFormat(Qt::PlainText);
    noticeLabel->hide();
    layout->addWidget(noticeLabel);

    filterEdit = new QLineEdit(this);
    filterEdit->setPlaceholderText(tr("Nodes, e.g. FRA or !DME"));
    filterEdit->setToolTip(tr("Endpoints outside the filter turn gray and the search goes on."));
    filterEdit->setClearButtonEnabled(true);
    filterEdit->setText(Configs::dataManager->settingsRepo->warp_finder_node_filter);
    nodeFilter = Scanner::ParseNodeFilter(filterEdit->text());
    auto *filterRow = new QHBoxLayout();
    auto *filterLabel = new QLabel(tr("Filter"), this);
    filterLabel->setBuddy(filterEdit);
    filterRow->addWidget(filterLabel);
    filterRow->addWidget(filterEdit, 1);
    layout->addLayout(filterRow);

    resultsView = new QTreeWidget(this);
    resultsView->setColumnCount(kWarpFinderColumnCount);
    resultsView->setHeaderLabels({QString(), tr("Endpoint"), tr("Node"), IpEntriesModel::tr("Latency"), IpEntriesModel::tr("Loss")});
    resultsView->setRootIsDecorated(false);
    resultsView->setUniformRowHeights(true);
    resultsView->setSelectionMode(QAbstractItemView::SingleSelection);
    resultsView->setEditTriggers(QAbstractItemView::NoEditTriggers);
    // windows11 fills a selected row with the accent only in a striped view; unstriped it gets a faint tint.
    resultsView->setAlternatingRowColors(true);
    resultsView->setAllColumnsShowFocus(true);
    auto *header = resultsView->header();
    header->setStretchLastSection(false);
    header->setSectionResizeMode(kWarpFinderCheckColumn, QHeaderView::ResizeToContents);
    header->setSectionResizeMode(kWarpFinderEndpointColumn, QHeaderView::Stretch);
    for (const int column : {kWarpFinderNodeColumn, kWarpFinderLatencyColumn, kWarpFinderLossColumn}) {
        header->setSectionResizeMode(column, QHeaderView::ResizeToContents);
    }
    layout->addWidget(resultsView, 1);

    placeholderLabel = new QLabel(tr("Working endpoints appear here"), resultsView->viewport());
    placeholderLabel->setAlignment(Qt::AlignCenter);
    placeholderLabel->setWordWrap(true);
    placeholderLabel->setProperty("colorRole", QStringLiteral("muted"));
    auto *placeholderLayout = new QVBoxLayout(resultsView->viewport());
    placeholderLayout->addWidget(placeholderLabel);

    auto *buttonRow = new QHBoxLayout();
    runButton = new QPushButton(this);
    runButton->setAutoDefault(false);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    buttons->button(QDialogButtonBox::Close)->setAutoDefault(false);
    useButton = buttons->addButton(tr("Use endpoint"), QDialogButtonBox::AcceptRole);
    useButton->setDefault(true);
    useButton->setEnabled(false);
    buttonRow->addWidget(runButton);
    selectAllButton = new QPushButton(tr("Select all"), this);
    selectAllButton->setAutoDefault(false);
    selectNoneButton = new QPushButton(tr("Select none"), this);
    selectNoneButton->setAutoDefault(false);
    checkedLabel = new QLabel(this);
    buttonRow->addWidget(selectAllButton);
    buttonRow->addWidget(selectNoneButton);
    buttonRow->addWidget(checkedLabel);
    connect(selectAllButton, &QPushButton::clicked, this, [this] {
        for (const auto &hit : shownHits) checkedKeys.insert(warpFinderKey(hit.entry));
        // showHits early-outs on identical hits; force the check states by rebuilding.
        shownHits.clear();
        refresh();
        updateCheckedLabel();
    });
    connect(selectNoneButton, &QPushButton::clicked, this, [this] {
        checkedKeys.clear();
        shownHits.clear();
        refresh();
        updateCheckedLabel();
    });
    buttonRow->addWidget(buttons, 1);
    layout->addLayout(buttonRow);

    refreshTimer = new QTimer(this);
    refreshTimer->setSingleShot(true);
    refreshTimer->setInterval(kWarpFinderRefreshMs);
    connect(refreshTimer, &QTimer::timeout, this, [this] { refresh(); });

    connect(filterEdit, &QLineEdit::textChanged, this, [this] { filterChanged(); });
    connect(runButton, &QPushButton::clicked, this, [this] { runClicked(); });
    connect(useButton, &QPushButton::clicked, this, [this] { useSelected(); });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(resultsView, &QTreeWidget::itemDoubleClicked, this, [this] { useSelected(); });
    connect(resultsView, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem *item, int column) {
        if (populating || column != kWarpFinderCheckColumn) return;
        const QString key = item->data(kWarpFinderEndpointColumn, kWarpFinderKeyRole).toString();
        if (item->checkState(kWarpFinderCheckColumn) == Qt::Checked) checkedKeys.insert(key);
        else checkedKeys.remove(key);
        updateCheckedLabel();
    });
    connect(resultsView, &QTreeWidget::itemSelectionChanged, this, [this] {
        if (!populating) selectionByUser = !resultsView->selectedItems().isEmpty();
        useButton->setEnabled(!shownHits.isEmpty());
    });

    auto *manager = Scanner::ScanManager::instance();
    const auto onRunChanged = [this](int id) {
        if (runId < 0 && id == runId) scheduleRefresh();
    };
    connect(manager, &Scanner::ScanManager::progressChanged, this, onRunChanged);
    connect(manager, &Scanner::ScanManager::resultsChanged, this, onRunChanged);
    connect(manager, &Scanner::ScanManager::statusChanged, this, onRunChanged);

    start();

    const auto *scr = screen() ? screen() : QGuiApplication::primaryScreen();
    const int line = fontMetrics().height();
    const QSize wanted = sizeHint().expandedTo(QSize(line * 30, line * 22));
    resize(scr != nullptr ? wanted.boundedTo(scr->availableGeometry().size()) : wanted);
}

DialogWarpFinder::~DialogWarpFinder() {
    forgetRun();
}

QString DialogWarpFinder::OverrideOrigin(const std::shared_ptr<Configs::Profile> &profile) {
    if (profile == nullptr || !Configs::EndpointOverrideBlocker(profile).isEmpty()) return {};
    const auto endpoint = Configs::ResolveEndpointSource(profile->endpoint);
    return endpoint.address.isEmpty() ? QString() : endpoint.origin;
}

void DialogWarpFinder::done(int result) {
    forgetRun();
    auto &settings = *Configs::dataManager->settingsRepo;
    if (const auto text = filterEdit->text().trimmed(); settings.warp_finder_node_filter != text) {
        settings.warp_finder_node_filter = text;
        settings.Save();
    }
    QDialog::done(result);
}

void DialogWarpFinder::start() {
    forgetRun();
    startError.clear();
    selectionByUser = false;
    checkedKeys.clear();
    updateCheckedLabel();
    showHits({});
    clock.start();
    QString error;
    if (const int id = Scanner::ScanManager::instance()->StartWarpFinder(base, nodeFilter, &error); id < 0) {
        runId = id;
    } else {
        startError = error.isEmpty() ? tr("The search could not be started") : error;
    }
    refresh();
}

void DialogWarpFinder::forgetRun() {
    refreshTimer->stop();
    if (runId >= 0) return;
    Scanner::ScanManager::instance()->ForgetWarpFinder(std::exchange(runId, 0));
}

void DialogWarpFinder::scheduleRefresh() {
    if (!refreshTimer->isActive()) refreshTimer->start();
}

void DialogWarpFinder::refresh() {
    refreshTimer->stop();
    auto *manager = Scanner::ScanManager::instance();
    const bool started = runId < 0;
    const bool running = started && manager->IsRunning(runId);
    const auto live = started ? manager->LiveState(runId) : Scanner::ScanLiveState{};
    const int found = static_cast<int>(live.hits.size());
    const int usable = warpFinderUsable(live.hits, nodeFilter);

    showHits(live.hits);

    QString status;
    QString role;
    if (!started) {
        status = startError;
        role = QStringLiteral("danger");
    } else if (running) {
        if (live.stopping) status = tr("Stopping");
        else status = live.stage.isEmpty() ? Scanner::ScanManager::tr("Preparing") : live.stage;
    } else if (usable > 0) {
        const qint64 seconds = live.total > 0 ? static_cast<qint64>(qMin(live.tested, live.total)) : clock.elapsed() / 1000;
        status = tr("Found %n endpoint(s) in %1 s", nullptr, usable).arg(seconds);
        role = QStringLiteral("success");
    } else if (found > 0) {
        status = tr("Every endpoint found is outside the node filter");
    } else if (!live.error.isEmpty()) {
        status = live.error;
        role = QStringLiteral("danger");
    } else {
        status = live.log.isEmpty() ? tr("No working endpoint found") : live.log.constLast();
    }
    statusLabel->setText(status);
    warpFinderSetColorRole(statusLabel, role);

    const QString detail = running && !live.stopping && !live.log.isEmpty() ? live.log.constLast() : QString();
    detailLabel->setText(detail);
    detailLabel->setVisible(!detail.isEmpty() && detail != status);

    progressRow->setVisible(running);
    if (running) {
        if (live.total == 0) {
            progressBar->setRange(0, 0);
        } else {
            const quint64 total = qMin<quint64>(live.total, std::numeric_limits<int>::max());
            const quint64 tested = qMin(live.tested, total);
            progressBar->setRange(0, static_cast<int>(total));
            progressBar->setValue(static_cast<int>(tested));
            progressBar->setFormat(tr("%1 s of %2 s").arg(tested).arg(total));
        }
        foundLabel->setText(tr("Found %n", nullptr, usable));
    }

    QStringList notices;
    if (live.warpJunk) {
        notices << tr("Plain WireGuard is blocked on this network, but it gets through with AmneziaWG junk packets. Using an endpoint "
                      "turns them on.");
    }
    if (live.warpHttp2) {
        notices << tr("HTTP/3 is blocked on this network, but HTTP/2 gets through. Using an endpoint turns on the fallback to HTTP/2 for the generated profiles.");
    }
    if (!overrideOrigin.isEmpty()) {
        notices << tr("This profile dials %1 instead of its own address. Generated profiles use their own address.")
                       .arg(overrideOrigin);
    }
    noticeLabel->setText(notices.join(QLatin1Char('\n')));
    noticeLabel->setVisible(!notices.isEmpty());

    placeholderLabel->setVisible(running && found == 0);
    runButton->setText(running ? tr("Stop") : tr("Search again"));
    runButton->setEnabled(!running || !live.stopping);
}

void DialogWarpFinder::showHits(const QList<Scanner::WarpHit> &hits) {
    // Hits outside the filter sink below the rest; each part stays best first.
    auto ordered = hits;
    std::stable_partition(ordered.begin(), ordered.end(),
                          [this](const Scanner::WarpHit &hit) { return Scanner::NodePasses(nodeFilter, hit.node); });
    if (nodeFilter == shownFilter && warpFinderSameHits(ordered, shownHits)) return;
    QString keep;
    if (const auto selected = resultsView->selectedItems(); selectionByUser && !selected.isEmpty()) {
        keep = selected.first()->data(kWarpFinderEndpointColumn, kWarpFinderKeyRole).toString();
    }

    const QScopedValueRollback guard(populating, true);
    resultsView->clear();
    const QString unknown(QChar(0x2014));
    const QColor mutedToken = themeManager()->tokens.muted;
    const QBrush muted(mutedToken.isValid() ? mutedToken : resultsView->palette().color(QPalette::Disabled, QPalette::Text));
    QTreeWidgetItem *select = nullptr;
    for (const auto &hit : ordered) {
        const auto &entry = hit.entry;
        auto *item = new QTreeWidgetItem(resultsView);
        item->setText(kWarpFinderEndpointColumn, entry.port > 0 ? DisplayAddress(entry.cidr, entry.port) : entry.cidr);
        item->setText(kWarpFinderNodeColumn, hit.node.isEmpty() ? unknown : hit.node);
        item->setText(kWarpFinderLatencyColumn, entry.latencyMs > 0 ? IpEntriesModel::tr("%1 ms").arg(entry.latencyMs) : unknown);
        item->setText(kWarpFinderLossColumn, entry.lossPct >= 0 ? IpEntriesModel::tr("%1%").arg(entry.lossPct) : unknown);
        for (const int column : {kWarpFinderLatencyColumn, kWarpFinderLossColumn}) {
            item->setTextAlignment(column, Qt::AlignRight | Qt::AlignVCenter);
        }
        if (!Scanner::NodePasses(nodeFilter, hit.node)) {
            for (int column = 0; column < kWarpFinderColumnCount; ++column) item->setForeground(column, muted);
        }
        const QString key = warpFinderKey(entry);
        item->setData(kWarpFinderEndpointColumn, kWarpFinderKeyRole, key);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(kWarpFinderCheckColumn, checkedKeys.contains(key) ? Qt::Checked : Qt::Unchecked);
        if (select == nullptr && !keep.isEmpty() && key == keep) select = item;
    }
    shownHits = ordered;
    shownFilter = nodeFilter;

    // Until the user picks a row, the selection follows the best endpoint the filter passes.
    if (select == nullptr) {
        selectionByUser = false;
        if (!ordered.isEmpty() && Scanner::NodePasses(nodeFilter, ordered.first().node)) select = resultsView->topLevelItem(0);
    }
    if (select != nullptr) resultsView->setCurrentItem(select);
    useButton->setEnabled(!shownHits.isEmpty());
    updateCheckedLabel();
}

void DialogWarpFinder::filterChanged() {
    nodeFilter = Scanner::ParseNodeFilter(filterEdit->text());
    if (nodeFilter == shownFilter) return;
    if (runId < 0) Scanner::ScanManager::instance()->SetWarpFinderNodeFilter(runId, nodeFilter);
    refresh();
}

void DialogWarpFinder::runClicked() {
    auto *manager = Scanner::ScanManager::instance();
    if (runId < 0 && manager->IsRunning(runId)) {
        manager->Pause(runId);
        refresh();
        return;
    }
    start();
}

void DialogWarpFinder::updateCheckedLabel() {
    if (checkedLabel == nullptr) return;
    int count = 0;
    for (const auto &hit : shownHits) {
        if (checkedKeys.contains(warpFinderKey(hit.entry))) ++count;
    }
    checkedLabel->setText(tr("%n endpoint(s) checked", nullptr, count));
}

void DialogWarpFinder::useSelected() {
    if (shownHits.isEmpty()) return;
    QList<Configs::IpListEntry> entries;
    for (const auto &hit : shownHits) {
        if (checkedKeys.contains(warpFinderKey(hit.entry))) entries << hit.entry;
    }
    if (entries.isEmpty()) {
        // Nothing checked: only the lowest-latency endpoint that passes the node filter
        // (shownHits is best-first within the passing part), else the lowest overall.
        const Scanner::WarpHit *best = nullptr;
        for (const auto &hit : shownHits) {
            if (!Scanner::NodePasses(nodeFilter, hit.node)) continue;
            const int latency = hit.entry.latencyMs > 0 ? hit.entry.latencyMs : INT_MAX;
            const int bestLatency = best != nullptr && best->entry.latencyMs > 0 ? best->entry.latencyMs : INT_MAX;
            if (best == nullptr || latency < bestLatency) best = &hit;
        }
        if (best == nullptr) {
            for (const auto &hit : shownHits) {
                const int latency = hit.entry.latencyMs > 0 ? hit.entry.latencyMs : INT_MAX;
                const int bestLatency = best != nullptr && best->entry.latencyMs > 0 ? best->entry.latencyMs : INT_MAX;
                if (best == nullptr || latency < bestLatency) best = &hit;
            }
        }
        if (best == nullptr) return;
        entries << best->entry;
    }
    const auto live = runId < 0 ? Scanner::ScanManager::instance()->LiveState(runId) : Scanner::ScanLiveState{};
    forgetRun();
    generateEntries(entries, live.warpJunk, live.warpHttp2);
    accept();
}

void DialogWarpFinder::generateEntries(const QList<Configs::IpListEntry> &entries, bool junk, bool http2) {
    // The source group: the base profile's group (an editor draft carries it too);
    // a draft without a valid group falls back to the current group.
    int gid = base != nullptr ? base->gid : -1;
    if (Configs::dataManager->groupsRepo->GetGroup(gid) == nullptr) {
        gid = Configs::dataManager->settingsRepo->current_group;
    }
    if (base == nullptr || base->outbound == nullptr ||
        Configs::dataManager->groupsRepo->GetGroup(gid) == nullptr) {
        QMessageBox::warning(this, tr("Find WARP endpoint"), tr("No profile could be generated."));
        return;
    }
    QList<std::shared_ptr<Configs::Profile>> clones;
    for (const auto &entry : entries) {
        auto clone = Configs::ProfilesRepo::NewProfile(base->type);
        if (clone->outbound == nullptr || clone->outbound->invalid ||
            !clone->outbound->ParseFromJson(base->outbound->ExportToJson())) {
            continue;
        }
        clone->gid = gid;
        clone->endpoint = base->endpoint;
        if (!Scanner::ApplyWarpEndpoint(*clone, entry, junk, http2)) continue;
        const QString host = entry.cidr.section(QLatin1Char('/'), 0, 0);
        const QString suffix = entry.port > 0 ? QStringLiteral("%1:%2").arg(host).arg(entry.port) : host;
        const QString baseName = !base->outbound->name.isEmpty() ? base->outbound->name : base->name;
        clone->name = baseName.isEmpty() ? suffix : QStringLiteral("%1 %2").arg(baseName, suffix);
        clone->outbound->name = clone->name;
        clone->ClearTestResults();
        if (entry.latencyMs > 0) {
            clone->latency = entry.latencyMs;
            clone->latency_at = QDateTime::currentSecsSinceEpoch();
        }
        clones << clone;
    }
    if (clones.isEmpty() || !Configs::dataManager->profilesRepo->AddProfileBatch(clones, gid)) {
        QMessageBox::warning(this, tr("Find WARP endpoint"), tr("No profile could be generated."));
        return;
    }
    QList<int> ids;
    for (const auto &clone : clones) ids << clone->id;
    if (const auto group = Configs::dataManager->groupsRepo->GetGroup(gid);
        group != nullptr && group->Reposition(ids)) {
        Configs::dataManager->groupsRepo->Save(group);
    }
    Engine::EngineEvents::ProfilesChanged(ids);
    MW_show_log(tr("Generated %n WARP profile(s)", nullptr, static_cast<int>(clones.size())));
    // Generated profiles get exit IP and latency tested automatically, in that order.
    if (auto *host = Engine::host(); host != nullptr && host->tests() != nullptr) {
        host->tests()->queueIpTests(ids, [ids] {
            if (auto *h = Engine::host(); h != nullptr && h->tests() != nullptr) {
                h->tests()->queueUrlTests(ids, {}, true);
            }
        }, true);
    }
}
