def format_errors (errors) -> list[dict[str, str]]:
    custom_errors: list[dict[str, str]] = []
    for error in errors:
        field = str(error["loc"][-1])
        message = str(error["msg"])
        custom_errors.append({
            "field": field,
            "message": message,
        })

    return custom_errors
