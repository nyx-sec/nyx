#include <QDir>
#include <QFile>
#include <cstdlib>

void save_output() {
    QString note = QString::fromLocal8Bit(std::getenv("OUTPUT_NOTE"));
    QFile out;
    out.setFileName(QDir::tempPath() + "/output.txt");
    if (out.open(QIODevice::WriteOnly)) {
        out.write(note.toUtf8());
        out.close();
    }
}
