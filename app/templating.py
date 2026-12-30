"""Shared Jinja2Templates instance with automatic bilingual msg/error translation."""
from __future__ import annotations

from pathlib import Path
from fastapi.templating import Jinja2Templates

from . import i18n

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


class I18nTemplates(Jinja2Templates):
    def TemplateResponse(self, request, name: str, context: dict | None = None, *args, **kwargs):
        ctx = dict(context or {})
        lang = request.cookies.get("hp_lang", "en") if request else "en"
        if "msg" in ctx and isinstance(ctx["msg"], str) and ctx["msg"]:
            ctx["msg"] = i18n.translate_msg(ctx["msg"], lang)
        if "error" in ctx and isinstance(ctx["error"], str) and ctx["error"]:
            ctx["error"] = i18n.translate_msg(ctx["error"], lang)
        return super().TemplateResponse(request, name, ctx, *args, **kwargs)


templates = I18nTemplates(directory=str(TEMPLATES_DIR))
templates.env.globals["t"] = i18n.t
templates.env.globals["available_langs"] = i18n.available_langs
templates.env.globals["is_rtl"] = i18n.is_rtl
