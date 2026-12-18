"""Common built-in scalar SQL expressions for the extraction stage.

They target MySQL/MariaDB, whose metadata lives in information_schema and
whose extraction helpers (LENGTH/ASCII/SUBSTRING) are already used by this
tool. Custom expressions remain available for other schemas/dialects.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional, Tuple

_IDENTIFIER = re.compile(r"^[A-Za-z0-9_$]+$")


@dataclass(frozen=True)
class SqlPreset:
    key: str
    label: str
    expression: Optional[str] = None
    argument_kind: Optional[str] = None  # "table" | "table_columns"
    hint: str = ""


PRESETS: Tuple[SqlPreset, ...] = (
    SqlPreset("database", "当前数据库名", "database()"),
    SqlPreset("version", "数据库版本", "version()"),
    SqlPreset("user", "当前数据库用户", "user()"),
    SqlPreset("version_comment", "版本说明", "@@version_comment"),
    SqlPreset("hostname", "数据库主机名", "@@hostname"),
    SqlPreset("datadir", "数据库数据目录", "@@datadir", hint="需要相应权限，可能为空"),
    SqlPreset(
        "tables",
        "当前库所有表名",
        "(SELECT GROUP_CONCAT(table_name ORDER BY table_name) "
        "FROM information_schema.tables WHERE table_schema=database())",
        hint="多个表名以逗号分隔",
    ),
    SqlPreset(
        "columns",
        "当前库所有列名",
        "(SELECT GROUP_CONCAT(column_name ORDER BY table_name, ordinal_position) "
        "FROM information_schema.columns WHERE table_schema=database())",
        hint="多个列名以逗号分隔",
    ),
    SqlPreset(
        "table_map",
        "当前库表名与列名",
        "(SELECT GROUP_CONCAT(CONCAT(table_name, ':', column_name) "
        "ORDER BY table_name, ordinal_position SEPARATOR ',') "
        "FROM information_schema.columns WHERE table_schema=database())",
        hint="形如 users:password,users:username",
    ),
    SqlPreset(
        "table_columns",
        "指定表的列名",
        argument_kind="table",
        hint="选择一个表，列出它的列名",
    ),
    SqlPreset(
        "table_data",
        "指定表的数据",
        argument_kind="table_columns",
        hint="选择表与要显示的列，多个字段用冒号分隔、行用逗号分隔",
    ),
)


def _validate_identifier(value: str, label: str) -> str:
    value = (value or "").strip()
    if not value:
        raise ValueError("%s不能为空" % label)
    if not _IDENTIFIER.fullmatch(value):
        raise ValueError("%s只能包含字母、数字、下划线和 $，不支持空格/引号/反引号；复杂名称请用自定义表达式" % label)
    return value


def build_preset_expression(
    preset: SqlPreset,
    *,
    table: str = "",
    columns: str = "",
) -> str:
    """Return the expression for a preset, validating its small parameters."""
    if preset.expression is not None:
        return preset.expression
    if preset.argument_kind == "table":
        table_name = _validate_identifier(table, "表名")
        return (
            "(SELECT GROUP_CONCAT(column_name ORDER BY ordinal_position) "
            "FROM information_schema.columns WHERE table_schema=database() "
            "AND table_name='%s')" % table_name
        )
    if preset.argument_kind == "table_columns":
        table_name = _validate_identifier(table, "表名")
        raw_columns = [part.strip() for part in (columns or "").split(",")]
        raw_columns = [part for part in raw_columns if part]
        if not raw_columns:
            raise ValueError("至少填写一个列名，多个列名用英文逗号分隔")
        names = [_validate_identifier(part, "列名") for part in raw_columns]
        quoted_columns = ", ".join("`%s`" % name for name in names)
        return (
            "(SELECT GROUP_CONCAT(CONCAT_WS(':', %s) SEPARATOR ',') FROM `%s`)"
            % (quoted_columns, table_name)
        )
    raise ValueError("未知的内置表达式类型")
