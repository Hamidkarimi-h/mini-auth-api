import json
import jwt

from django.conf import settings
from django.http import JsonResponse
from django.contrib.auth.models import User
from django.contrib.auth import authenticate
from django.views.decorators.csrf import csrf_exempt


@csrf_exempt
def register(request):
    if request.method != "POST":
        return JsonResponse(
            {"error": "method not allowed"},
            status=405
        )

    data = json.loads(request.body)

    username = data.get("username")
    password = data.get("password")

    if len(password) < 6:
        return JsonResponse(
            {"error": "password must be at least 6 characters"},
            status=400
        )

    if User.objects.filter(username=username).exists():
        return JsonResponse(
            {"error": "username already exists"},
            status=400
        )

    User.objects.create_user(
        username=username,
        password=password
    )

    return JsonResponse(
        {"message": "user created successfully"},
        status=201
    )


@csrf_exempt
def login_view(request):
    if request.method != "POST":
        return JsonResponse(
            {"error": "method not allowed"},
            status=405
        )

    data = json.loads(request.body)

    username = data.get("username")
    password = data.get("password")

    user = authenticate(
        username=username,
        password=password
    )

    if not user:
        return JsonResponse(
            {"error": "invalid credentials"},
            status=401
        )

    token = jwt.encode(
        {"user_id": user.id},
        settings.JWT_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )

    return JsonResponse({"token": token})


def profile(request):
    auth_header = request.headers.get("Authorization")

    if not auth_header:
        return JsonResponse(
            {"error": "token required"},
            status=401
        )

    try:
        
        token = auth_header.split()[0]
        token = token.encode("utf-8")
        payload = jwt.decode(
            token,
            settings.JWT_SECRET,
            algorithms=[settings.JWT_ALGORITHM]
        )

        user = User.objects.get(id=payload["user_id"])

    except Exception as e:
        return JsonResponse(
        {"error": str(e)},
        status=401
    )

    return JsonResponse(
        {"username": user.username}
    )