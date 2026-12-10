def format_display_name(first_name: str, last_name: str) -> str:
    first = first_name.strip().title()
    last = last_name.strip().title()
    return f"{first} {last}".strip()


def paginate(items: list, page: int = 1, per_page: int = 20) -> list:
    if page < 1:
        page = 1
    start = (page - 1) * per_page
    return items[start : start + per_page]
