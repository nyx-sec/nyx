static void dispose_value(char *ptr)
{
    delete ptr;
}

char after_value()
{
    char *ptr = new char('x');
    dispose_value(ptr);
    return *ptr;
}
