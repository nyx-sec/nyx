struct Counter {
	int hits;
};

Counter *make_counter();
void show(int v);

// A deleted pointer that is rebound, nulled or only measured reads no
// freed memory.

void rebound()
{
	Counter *c = new Counter;
	delete c;
	c = make_counter();
	show(c->hits);
}

void nulled()
{
	Counter *c = new Counter;
	delete c;
	c = nullptr;
	if (c)
		show(c->hits);
}

void measured()
{
	Counter *c = new Counter;
	delete c;
	show(static_cast<int>(sizeof(*c) + sizeof(decltype(c->hits))));
}
