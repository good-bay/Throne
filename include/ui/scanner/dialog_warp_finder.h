#pragma once

#include <QDialog>
#include <QElapsedTimer>
#include <QList>
#include <QSet>
#include <QString>
#include <memory>

#include "include/database/entities/IpList.h"
#include "include/scanner/ScanManager.h"

namespace Configs {
    class Profile;
}

class QLabel;
class QLineEdit;
class QProgressBar;
class QPushButton;
class QTimer;
class QTreeWidget;

// Searches for WARP endpoints that pass data on this network; the search starts with the dialog.
class DialogWarpFinder : public QDialog {
    Q_OBJECT

public:
    // overrideOrigin: the endpoint source the profile dials instead of its own address, empty when there is none.
    // "Use endpoint" generates profiles from the checked endpoints (or the lowest-latency one
    // when none is checked) into the source profile's group, from both entry points.
    DialogWarpFinder(std::shared_ptr<Configs::Profile> base, const QString &overrideOrigin, QWidget *parent);

    ~DialogWarpFinder() override;

    // E.g. IP list "Foo"; empty when the profile dials its own address.
    [[nodiscard]] static QString OverrideOrigin(const std::shared_ptr<Configs::Profile> &profile);

    void done(int result) override;


private:
    const std::shared_ptr<Configs::Profile> base;
    const QString overrideOrigin;
    int runId = 0;
    QString startError;
    QElapsedTimer clock;
    // In row order: hits outside the node filter last.
    QList<Scanner::WarpHit> shownHits;
    Scanner::NodeFilter nodeFilter;
    Scanner::NodeFilter shownFilter;
    bool selectionByUser = false;
    QSet<QString> checkedKeys;
    bool populating = false;

    QLabel *statusLabel;
    QLabel *detailLabel;
    QWidget *progressRow;
    QProgressBar *progressBar;
    QLabel *foundLabel;
    QLabel *noticeLabel;
    QLineEdit *filterEdit;
    QTreeWidget *resultsView;
    QLabel *placeholderLabel;
    QPushButton *runButton;
    QPushButton *useButton;
    QLabel *checkedLabel = nullptr;
    QPushButton *selectAllButton = nullptr;
    QPushButton *selectNoneButton = nullptr;
    QTimer *refreshTimer;

    void start();

    void forgetRun();

    void scheduleRefresh();

    void refresh();

    void showHits(const QList<Scanner::WarpHit> &hits);

    void filterChanged();

    void runClicked();

    void useSelected();

    void generateEntries(const QList<Configs::IpListEntry> &entries, bool junk, bool http2);

    void updateCheckedLabel();
};
