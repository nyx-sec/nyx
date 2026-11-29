import hashlib
import time

from django.core.mail import send_mail
from django.shortcuts import redirect

from .models import Profile


def register(request):
    user = create_inactive_user(request.POST)
    # Predictable account activation value, stored and mailed.
    activation = hashlib.md5((user.email + str(time.time())).encode()).hexdigest()
    Profile.objects.create(user=user, activation=activation)
    send_mail("Welcome", "Activate: https://example.com/activate/%s/" % activation,
              "noreply@example.com", [user.email])
    return redirect("done")
