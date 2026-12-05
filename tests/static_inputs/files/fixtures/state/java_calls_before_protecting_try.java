class RecordingHandle implements AutoCloseable {
    boolean closed;
    void setInt(int value) {
        if (value < 0) throw new IllegalArgumentException();
    }
    public void close() { closed = true; }
}

class RecordingFactory {
    RecordingHandle last;
    RecordingHandle prepareStatement() {
        return last = new RecordingHandle();
    }
}

class CleanupScopes {
    static void preflight(RecordingFactory f, int value) {
        RecordingHandle exposed = f.prepareStatement();
        exposed.setInt(value);
        exposed.setInt(value);
        try {} finally { exposed.close(); }
    }

    static void nested(RecordingFactory f, RecordingHandle other, int value) {
        try {
            RecordingHandle nestedExposed = f.prepareStatement();
            nestedExposed.setInt(value);
            try {} finally { nestedExposed.close(); }
        } finally { other.close(); }
    }

    static void encompassing(RecordingFactory f, int value) {
        RecordingHandle covered = null;
        try {
            covered = f.prepareStatement();
            covered.setInt(value);
            try {} finally { covered.close(); covered = null; }
        } finally { if (covered != null) covered.close(); }
    }

    static void catching(RecordingFactory f, int value) {
        RecordingHandle caught = null;
        try {
            caught = f.prepareStatement();
            caught.setInt(value);
            try {} finally { caught.close(); }
        } catch (IllegalArgumentException e) {
            if (caught != null) caught.close();
        }
    }

    static void early(RecordingFactory f, int value) {
        RecordingHandle early = f.prepareStatement();
        try {
            early.setInt(value);
            if (value == 0) return;
        } finally { early.close(); }
    }

    static void managed(RecordingFactory f, int value) {
        try (RecordingHandle managed = f.prepareStatement()) {
            managed.setInt(value);
        }
    }
}
