// A function in a namespace that deletes its parameter deletes the
// caller's already deleted pointer again; one that never reads it does not.
namespace lt_ns {

void lt_drop(char *p)
{
    delete p;
}

void lt_keep(char *p)
{
}

void lt_deleted_twice()
{
    char *p = new char;
    delete p;
    lt_drop(p);
}

void lt_deleted_then_kept()
{
    char *q = new char;
    delete q;
    lt_keep(q);
}

} // namespace lt_ns
