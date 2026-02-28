import logging
import uuid
from datetime import datetime, timedelta

from django.utils.translation import gettext_lazy as _
from django.conf import settings
from django.contrib import auth
from django.contrib.auth import REDIRECT_FIELD_NAME
from django.contrib.auth import get_user_model
from django.contrib.auth import logout
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.hashers import make_password
from django.http import HttpResponseRedirect, HttpResponseForbidden, JsonResponse
from django.http.request import HttpRequest
from django.http.response import HttpResponse
from django.shortcuts import get_object_or_404
from django.shortcuts import render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from django.utils.decorators import method_decorator

from djangoblog.utils import send_email, get_sha256, get_current_site, generate_code, delete_sidebar_cache
from djangoblog.base_views import SecureFormView, LoginFormView, LogoutRedirectView
from . import utils
from .forms import RegisterForm, LoginForm, ForgetPasswordForm, ForgetPasswordCodeForm
from .models import BlogUser

logger = logging.getLogger(__name__)


# Token 存储（生产环境建议使用 Redis 或数据库）
# 格式: {token: {'user_id': user_id, 'expires': datetime}}
_auth_tokens = {}


def generate_auth_token(user_id):
    """生成24小时有效的认证token"""
    token = str(uuid.uuid4())
    expires = datetime.now() + timedelta(hours=24)
    _auth_tokens[token] = {
        'user_id': user_id,
        'expires': expires
    }
    return token


def validate_auth_token(token):
    """验证token是否有效"""
    if not token or token not in _auth_tokens:
        return None
    token_data = _auth_tokens[token]
    if datetime.now() > token_data['expires']:
        del _auth_tokens[token]
        return None
    return token_data['user_id']


def get_user_from_token(request):
    """从请求中获取用户（优先从token）"""
    # 先检查cookie中的token
    token = request.COOKIES.get('auth_token')
    if token:
        user_id = validate_auth_token(token)
        if user_id:
            try:
                return BlogUser.objects.get(id=user_id)
            except BlogUser.DoesNotExist:
                pass
    # 回退到Django默认的session认证
    if request.user.is_authenticated:
        return request.user
    return None


# Create your views here.

class RegisterView(SecureFormView):
    """
    用户注册视图（重构版）

    使用 SecureFormView 基类，自动提供 CSRF 保护
    """
    form_class = RegisterForm
    template_name = 'account/registration_form.html'

    def form_valid(self, form):
        if form.is_valid():
            user = form.save(False)
            user.is_active = False
            user.source = 'Register'
            user.save(True)
            site = get_current_site().domain
            sign = get_sha256(get_sha256(settings.SECRET_KEY + str(user.id)))

            if settings.DEBUG:
                site = '127.0.0.1:8000'
            path = reverse('account:result')
            url = "http://{site}{path}?type=validation&id={id}&sign={sign}".format(
                site=site, path=path, id=user.id, sign=sign)

            content = """
                            <p>请点击下面链接验证您的邮箱</p>

                            <a href="{url}" rel="bookmark">{url}</a>

                            再次感谢您！
                            <br />
                            如果上面链接无法打开，请将此链接复制至浏览器。
                            {url}
                            """.format(url=url)
            print(url,'is url')
            send_email(
                emailto=[
                    user.email,
                ],
                title='验证您的电子邮箱',
                content=content)

            url = reverse('accounts:result') + \
                  '?type=register&id=' + str(user.id)
            return HttpResponseRedirect(url)
        else:
            return self.render_to_response({
                'form': form
            })


class LogoutView(LogoutRedirectView):
    """
    用户登出视图（重构版）

    使用 LogoutRedirectView 基类，自动禁用缓存
    """
    url = '/login/'

    def get(self, request, *args, **kwargs):
        logout(request)
        delete_sidebar_cache()
        # 获取响应对象并删除登录标记 cookie
        response = super(LogoutView, self).get(request, *args, **kwargs)
        response.delete_cookie('logged_user')
        return response


class LoginView(LoginFormView):
    """
    用户登录视图（重构版）

    使用 LoginFormView 基类，自动提供：
    - 敏感参数保护（password）
    - CSRF 保护
    - 禁用缓存
    """
    form_class = LoginForm
    template_name = 'account/login.html'
    success_url = '/'
    redirect_field_name = REDIRECT_FIELD_NAME

    def get_context_data(self, **kwargs):
        redirect_to = self.request.GET.get(self.redirect_field_name)
        if redirect_to is None:
            redirect_to = '/'
        kwargs['redirect_to'] = redirect_to

        return super(LoginView, self).get_context_data(**kwargs)

    def form_valid(self, form):
        form = AuthenticationForm(data=self.request.POST, request=self.request)

        if form.is_valid():
            delete_sidebar_cache()
            logger.info(self.redirect_field_name)

            auth.login(self.request, form.get_user())
            # 设置登录有效期
            if self.request.POST.get("remember"):
                self.request.session.set_expiry(settings.REMEMBER_ME_LOGIN_TTL)
                cookie_max_age = settings.REMEMBER_ME_LOGIN_TTL
            else:
                # 使用Django默认的2周
                self.request.session.set_expiry(settings.SESSION_COOKIE_AGE)
                cookie_max_age = settings.SESSION_COOKIE_AGE

            # 获取响应对象并设置登录标记 cookie
            response = super(LoginView, self).form_valid(form)
            response.set_cookie(
                'logged_user',
                'true',
                max_age=cookie_max_age,
                httponly=False,  # 允许 JavaScript 访问
                samesite='Lax'
            )
            return response
            # return HttpResponseRedirect('/')
        else:
            return self.render_to_response({
                'form': form
            })

    def get_success_url(self):

        redirect_to = self.request.POST.get(self.redirect_field_name)
        if not url_has_allowed_host_and_scheme(
                url=redirect_to, allowed_hosts=[
                    self.request.get_host()]):
            redirect_to = self.success_url
        return redirect_to


def account_result(request):
    type = request.GET.get('type')
    id = request.GET.get('id')

    user = get_object_or_404(get_user_model(), id=id)
    logger.info(type)
    if user.is_active:
        return HttpResponseRedirect('/')
    if type and type in ['register', 'validation']:
        if type == 'register':
            content = '''
    恭喜您注册成功，一封验证邮件已经发送到您的邮箱，请验证您的邮箱后登录本站。
    '''
            title = '注册成功'
        else:
            c_sign = get_sha256(get_sha256(settings.SECRET_KEY + str(user.id)))
            sign = request.GET.get('sign')
            if sign != c_sign:
                return HttpResponseForbidden()
            user.is_active = True
            user.save()
            content = '''
            恭喜您已经成功的完成邮箱验证，您现在可以使用您的账号来登录本站。
            '''
            title = '验证成功'
        return render(request, 'account/result.html', {
            'title': title,
            'content': content
        })
    else:
        return HttpResponseRedirect('/')


class ForgetPasswordView(SecureFormView):
    """
    忘记密码视图（重构版）

    使用 SecureFormView 基类，自动提供 CSRF 保护
    """
    form_class = ForgetPasswordForm
    template_name = 'account/forget_password.html'

    def form_valid(self, form):
        if form.is_valid():
            blog_user = BlogUser.objects.filter(email=form.cleaned_data.get("email")).get()
            blog_user.password = make_password(form.cleaned_data["new_password2"])
            blog_user.save()
            return HttpResponseRedirect('/login/')
        else:
            return self.render_to_response({'form': form})


class ForgetPasswordEmailCode(View):

    def post(self, request: HttpRequest):
        form = ForgetPasswordCodeForm(request.POST)
        if not form.is_valid():
            return HttpResponse("错误的邮箱")
        to_email = form.cleaned_data["email"]

        code = generate_code()
        utils.send_verify_email(to_email, code)
        utils.set_code(to_email, code)

        return HttpResponse("ok")


@method_decorator(csrf_exempt, name='dispatch')
class APILoginView(View):
    """
    API登录视图 - 返回JSON响应
    """
    def post(self, request: HttpRequest):
        from django.middleware.csrf import get_token
        # 确保CSRF token被设置
        get_token(request)

        username = request.POST.get('username')
        password = request.POST.get('password')
        remember_val = request.POST.get('remember', 'false')
        remember = remember_val == 'true' or remember_val == True

        errors = {}

        if not username:
            errors['username'] = _('Username is required')
        if not password:
            errors['password'] = _('Password is required')

        if errors:
            return JsonResponse({
                'success': False,
                'errors': errors
            })

        # 验证用户
        from django.contrib.auth import authenticate
        user = authenticate(request, username=username, password=password)

        if user is None:
            return JsonResponse({
                'success': False,
                'errors': {
                    'general': _('Invalid username or password')
                }
            })

        if not user.is_active:
            return JsonResponse({
                'success': False,
                'errors': {
                    'general': _('Account is not activated. Please check your email.')
                }
            })

        # 登录用户
        auth.login(request, user)
        delete_sidebar_cache()

        # 设置session过期时间
        if remember:
            request.session.set_expiry(settings.REMEMBER_ME_LOGIN_TTL)
        else:
            request.session.set_expiry(settings.SESSION_COOKIE_AGE)

        # 生成token
        token = generate_auth_token(user.id)

        response = JsonResponse({
            'success': True,
            'token': token,
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'nickname': user.nickname if hasattr(user, 'nickname') else ''
            }
        })

        # 设置cookie
        cookie_max_age = settings.REMEMBER_ME_LOGIN_TTL if remember else settings.SESSION_COOKIE_AGE
        response.set_cookie(
            'logged_user',
            'true',
            max_age=cookie_max_age,
            httponly=False,
            samesite='Lax'
        )

        return response


@method_decorator(csrf_exempt, name='dispatch')
class APIRegisterView(View):
    """
    API注册视图 - 返回JSON响应
    """
    def post(self, request: HttpRequest):
        from django.middleware.csrf import get_token
        # 确保CSRF token被设置
        get_token(request)

        username = request.POST.get('username')
        email = request.POST.get('email')
        password1 = request.POST.get('password1')
        password2 = request.POST.get('password2')
        bio = request.POST.get('bio', '')

        errors = {}

        # 验证用户名
        if not username:
            errors['username'] = _('Username is required')
        elif len(username) < 3:
            errors['username'] = _('Username must be at least 3 characters')
        elif BlogUser.objects.filter(username=username).exists():
            errors['username'] = _('Username already exists')

        # 验证邮箱
        if not email:
            errors['email'] = _('Email is required')
        elif BlogUser.objects.filter(email=email).exists():
            errors['email'] = _('Email already exists')

        # 验证密码
        if not password1:
            errors['password1'] = _('Password is required')
        elif len(password1) < 8:
            errors['password1'] = _('Password must be at least 8 characters')

        if password1 != password2:
            errors['password2'] = _('Passwords do not match')

        if errors:
            return JsonResponse({
                'success': False,
                'errors': errors
            })

        # 创建用户
        try:
            user = BlogUser.objects.create_user(
                username=username,
                email=email,
                password=password1,
                bio=bio,
                is_active=True,  # 直接激活，跳过邮箱验证
                source='Register'
            )

            # 自动登录
            auth.login(request, user)
            delete_sidebar_cache()

            # 生成token
            token = generate_auth_token(user.id)

            response = JsonResponse({
                'success': True,
                'token': token,
                'user': {
                    'id': user.id,
                    'username': user.username,
                    'email': user.email,
                    'nickname': user.nickname if hasattr(user, 'nickname') else ''
                }
            })

            # 设置cookie
            response.set_cookie(
                'logged_user',
                'true',
                max_age=settings.SESSION_COOKIE_AGE,
                httponly=False,
                samesite='Lax'
            )

            return response

        except Exception as e:
            logger.error(f"Registration error: {e}")
            return JsonResponse({
                'success': False,
                'errors': {
                    'general': _('Registration failed, please try again')
                }
            })


@method_decorator(csrf_exempt, name='dispatch')
class APITokenVerifyView(View):
    """
    API Token验证视图
    """
    def get(self, request: HttpRequest):
        token = request.GET.get('token') or request.COOKIES.get('auth_token')

        if not token:
            return JsonResponse({
                'valid': False,
                'message': _('Token not provided')
            })

        user_id = validate_auth_token(token)

        if user_id:
            try:
                user = BlogUser.objects.get(id=user_id)
                return JsonResponse({
                    'valid': True,
                    'user': {
                        'id': user.id,
                        'username': user.username,
                        'email': user.email
                    }
                })
            except BlogUser.DoesNotExist:
                pass

        return JsonResponse({
            'valid': False,
            'message': _('Invalid or expired token')
        })
