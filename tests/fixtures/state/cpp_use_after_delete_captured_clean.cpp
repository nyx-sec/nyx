struct Counter {
	int hits;
};

Counter *make_counter();

// A lambda that captures the pointer by reference refills it after the
// delete.

int refilled_by_reference()
{
	Counter *c = new Counter;
	auto refill = [&c]() { c = make_counter(); };
	delete c;
	refill();
	return c->hits;
}

int refilled_by_default_capture()
{
	Counter *c = new Counter;
	auto refill = [&]() { c = make_counter(); };
	delete c;
	refill();
	return c->hits;
}
