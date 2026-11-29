import threading


# Building a lock holds nothing: it is acquired only by `with lock:` or
# `lock.acquire()`.
def make_counter():
    lock = threading.Lock()
    counter = {"n": 0}

    def bump():
        with lock:
            counter["n"] += 1

    return bump


def run_workers(jobs):
    error_lock = threading.Lock()
    errors = []
    for job in jobs:
        job.start(error_lock, errors)
    return errors
