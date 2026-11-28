#include <QDir>
#include <QFile>
#include <cstdlib>

void save_output() {
    char name_line[256]; QString name = QString::fromLocal8Bit(fgets(name_line, sizeof name_line, stdin));
    QFile out;
    out.setFileName(QDir::tempPath() + "/" + name);
    if (out.open(QIODevice::WriteOnly)) {
        out.close();
    }
}
