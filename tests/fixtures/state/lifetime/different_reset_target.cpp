static void clear_then_ignore(char *old, char *&result)
{
    delete old;
    result = nullptr;
}

void distinct_warning()
{
    char *item = new char('x');
    char *out = nullptr;
    clear_then_ignore(item, out);
    delete item;
}
