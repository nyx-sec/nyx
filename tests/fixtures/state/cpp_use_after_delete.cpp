struct Counter {
	int hits;
	void bump();
};

void show(int v);
void keep(void *p);

// Members, methods and elements of a deleted object are freed memory.

void read_member()
{
	Counter *c = new Counter;
	c->hits = 0;
	delete c;
	show(c->hits);
}

void call_method()
{
	Counter *c = new Counter;
	delete c;
	c->bump();
}

#ifndef NO_ARRAYS
void read_array()
{
	int *a = new int[8];
	delete[] a;
	keep(&a[3]);
}
#endif
