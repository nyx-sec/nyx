static void clear_then_ignore(char *old, char *&result)
{
    delete old;
    result = nullptr;
}

void reset_control()
{
    char *item = new char('x');
    clear_then_ignore(item, item);
    delete item;
}
