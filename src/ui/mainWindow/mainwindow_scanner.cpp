#include "include/ui/mainwindow.h"

#include <QDateTime>
#include <QMessageBox>

#include "include/database/DatabaseManager.h"
#include "include/database/GroupsRepo.h"
#include "include/database/IpScansRepo.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/entities/Group.h"
#include "include/engine/EditLocks.h"
#include "include/engine/services/ProfileService.h"
#include "include/global/Utils.hpp"
#include "include/scanner/ScanManager.h"
#include "include/scanner/ScanProfiles.h"
#include "include/ui/scanner/dialog_ip_lists.h"
#include "include/ui/scanner/dialog_warp_finder.h"

namespace {
    void mainWindowScannerNotice(QWidget *parent, const QString &title, const QString &text) {
        auto *box = new QMessageBox(QMessageBox::Warning, title, text, QMessageBox::Ok, parent);
        box->setTextFormat(Qt::PlainText);
        box->setAttribute(Qt::WA_DeleteOnClose);
        box->open();
    }
}

void MainWindow::showIpListsDialog(int selectListId) {
    if (m_ipListsDialog == nullptr) {
        m_ipListsDialog = new DialogIpLists(this);
        m_ipListsDialog->setAttribute(Qt::WA_DeleteOnClose);
    }
    ActivateWindow(m_ipListsDialog);
    if (selectListId >= 0) m_ipListsDialog->selectList(selectListId);
}

void MainWindow::refreshScannerDataView(bool force) {
    const auto *manager = Scanner::ScanManager::instance();
    QList<DataViewGenerator::ScannerPanelItem> items;
    for (const int id : manager->RunningScans()) {
        if (manager->IsWatched(id)) continue;
        auto name = m_scannerNames.constFind(id);
        if (name == m_scannerNames.constEnd()) {
            const auto scan = Configs::dataManager->ipScansRepo->GetIpScan(id);
            name = m_scannerNames.insert(id, scan != nullptr ? scan->name : QString());
        }
        const auto live = manager->LiveState(id);
        items.append({name.value(), live.tested, live.total, live.found});
    }
    const bool wasShown = m_scannerPanelShown;
    m_scannerPanelShown = !items.isEmpty();
    if (!wasShown && !m_scannerPanelShown && !force) return;
    dataViewGenerator_.setScannerPanel(items);
    // The throttle drops updates without a trailing flush, so the one removing the panel is forced.
    UpdateDataView(force || (wasShown && !m_scannerPanelShown));
}

std::shared_ptr<Configs::Profile> MainWindow::warpFinderTarget() {
    const auto *selection = ui->profilesTableView->selectionModel();
    if (selection == nullptr) return nullptr;
    // Whole-row selection: one range one row high is exactly one profile.
    const auto ranges = selection->selection();
    if (ranges.size() != 1 || ranges.constFirst().height() != 1) return nullptr;
    const int id = ranges.constFirst().topLeft().data(ProfilesTableModel::ProfileIdRole).toInt();
    const auto profile = Configs::dataManager->profilesRepo->GetProfile(id);
    return profile != nullptr && Scanner::IsWarpScanProfile(*profile) ? profile : nullptr;
}

void MainWindow::on_menu_find_warp_endpoint_triggered() {
    const auto profile = warpFinderTarget();
    if (profile == nullptr) return;
    const auto title = tr("Find WARP endpoint");
    // Checked up front too, so a refusal does not come after the whole search.
    if (Engine::IsBeingEdited(Engine::EditTarget::Profile, profile->id)) {
        mainWindowScannerNotice(this, title, tr("\"%1\" is open in an editor; close it and try again.").arg(profile->outbound->name));
        return;
    }
    QString error;
    const auto base = Scanner::CloneWarpScanBase(profile, &error);
    if (base == nullptr) {
        mainWindowScannerNotice(this, title, error);
        return;
    }
    // The dialog generates the checked endpoints (or the lowest-latency one) into
    // this profile's group itself, the same as from the profile editor.
    auto *finder = new DialogWarpFinder(base, DialogWarpFinder::OverrideOrigin(profile), this);
    finder->show();
}

