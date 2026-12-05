static void dispose_value(char *ptr)
{
    delete ptr;
}

char before_value()
{
    char *ptr = new char('x');
    char value = *ptr;
    dispose_value(ptr);
    return value;
}
