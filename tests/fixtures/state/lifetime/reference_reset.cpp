static void dispose_reference(char *&ptr)
{
    delete ptr;
    ptr = nullptr;
}

void after_reference()
{
    char *ptr = new char('x');
    dispose_reference(ptr);
    delete ptr;
}
