package app.util;

import java.util.ArrayList;

public class SafeList<E> extends ArrayList<E> {
    @Override
    public E get(int index) {
        if (index < 0 || index >= size()) {
            return null;
        }
        return super.get(index);
    }
}
