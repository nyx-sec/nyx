import threading


# The lock is taken and never released.
def take(items):
    lock = threading.Lock()
    lock.acquire()
    items.append(1)
