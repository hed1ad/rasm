// dasm-gui entry point. The Qt event loop belongs to C++ (ADR 0005).
//
//   dasm-gui [FILE]

#include <QApplication>
#include <QCommandLineParser>
#include <QTimer>

#include "ListingView.h"
#include "MainWindow.h"
#include "Palette.h"

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("dasm"));
    dasm::applyTheme();

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("dasm disassembler"));
    parser.addHelpOption();
#ifdef DASM_TEST_HOOKS
    parser.addOption({QStringLiteral("mock"), QStringLiteral("Open the synthetic program instead of a file.")});
    parser.addOption({QStringLiteral("screenshot"), QStringLiteral("Save a screenshot of the window and exit."),
                      QStringLiteral("png")});
    parser.addOption({QStringLiteral("palette"), QStringLiteral("With --screenshot: open the palette with this text."),
                      QStringLiteral("text")});
#endif
    parser.addPositionalArgument(QStringLiteral("file"), QStringLiteral("Binary to open."));
    parser.process(app);

    dasm::MainWindow win;
    win.show();

#ifdef DASM_TEST_HOOKS
    if (parser.isSet(QStringLiteral("mock"))) {
        win.openMock();
    } else
#endif
    if (!parser.positionalArguments().isEmpty()) {
        win.openFile(parser.positionalArguments().first());
    }

#ifdef DASM_TEST_HOOKS
    if (parser.isSet(QStringLiteral("screenshot"))) {
        const QString out = parser.value(QStringLiteral("screenshot"));
        const QString pal = parser.value(QStringLiteral("palette"));
        QObject::connect(&win.session(), &SessionObject::opened, &win, [&win, out, pal] {
            QTimer::singleShot(400, &win, [&win, out, pal] {
                if (!pal.isEmpty()) win.palette()->openWith(pal);
                QTimer::singleShot(200, &win, [&win, out] {
                    const bool ok = win.grab().save(out);
                    QApplication::exit(ok ? 0 : 1);
                });
            });
        });
        QTimer::singleShot(15000, &app, [] { QApplication::exit(2); });
    }
#endif
    return app.exec();
}
