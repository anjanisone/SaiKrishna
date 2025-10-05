from typing import Any

from django_filters.rest_framework import DjangoFilterBackend
from rest_framework import mixins, status, viewsets
from rest_framework.permissions import IsAdminUser
from rest_framework.request import Request
from rest_framework.response import Response
from rh_django_utils.admin_auth.filters_rest import AuthzFilterRest
from rh_django_utils.admin_auth.filters_rest_utils import from_url
from rh_django_utils.admin_auth.oak_admin_view import oak_admin_view

from django.conf import settings

from nummus.account.filters import AccountFilter, MultiAccountFilterFactory
from nummus.account.services import apply_broker_override, on_status_updated
from nummus.account.views import get_account_queryset_with_prefetched_data
from nummus.admin.account.serializers import AccountSerializer

from nummus.utils.multi_account import (
    get_user_id_from_request,
    use_multi_account_filter,
)


@oak_admin_view(
    "Crypto Accounts",
)
class AccountViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.UpdateModelMixin,
    viewsets.GenericViewSet,
):
    filter_backends = (DjangoFilterBackend,)
    filterset_class = AccountFilter
    lookup_field = "id"
    permission_classes = (IsAdminUser,)
    queryset = get_account_queryset_with_prefetched_data()
    serializer_class = AccountSerializer

    @property
    def page_size(self):
        return settings.ADMIN_PAGE_SIZE

    def get_queryset(self):
        queryset = self.queryset

        account_id = self.request.query_params.get("account_id")
        if account_id:
            try:
                from uuid import UUID
                UUID(account_id)
                return queryset.filter(id=account_id)
            except Exception:
                return queryset.none()
        if use_multi_account_filter(
            get_user_id_from_request(self.request), "admin_account"
        ):
            account_filter = MultiAccountFilterFactory.create_from_http_request(
                request=self.request,
                field_prefix="",
                additional_params=self.kwargs,
            )
            return account_filter.get_filtered_queryset(self.queryset)
        return self.queryset

    def retrieve(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        authz_filter = AuthzFilterRest(
            filter_id="agent_access_crypto_account_id",
            extractfn=from_url("accounts/:id"),
            enabled_servar_name="nummus/admin_accounts",
        )
        if not authz_filter.execute(request):
            # deny the request
            return Response(
                {"error": "Authz filter fail to execute request"},
                status=status.HTTP_403_FORBIDDEN,
            )
        return super().retrieve(request, *args, **kwargs)

    def update(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        authz_filter = AuthzFilterRest(
            filter_id="agent_access_crypto_account_id",
            extractfn=from_url("accounts/:id"),
            enabled_servar_name="nummus/admin_accounts_update",
        )
        if not authz_filter.execute(request):
            # deny the request
            return Response(
                {"error": "Authz filter fail to execute request"},
                status=status.HTTP_403_FORBIDDEN,
            )
        return super().update(request, *args, **kwargs)

    def partial_update(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        authz_filter = AuthzFilterRest(
            filter_id="agent_access_crypto_account_id",
            extractfn=from_url("accounts/:id"),
            enabled_servar_name="nummus/admin_accounts_partial_update",
        )
        if not authz_filter.execute(request):
            # deny the request
            return Response(
                {"error": "Authz filter fail to execute request"},
                status=status.HTTP_403_FORBIDDEN,
            )
        return super().partial_update(request, *args, **kwargs)

    def perform_update(self, serializer):
        if not serializer.validated_data.get("status"):
            return
        status = serializer.validated_data["status"]
        account = serializer.instance
        apply_broker_override(account, status)
        on_status_updated(account)
        account.refresh_from_db()
