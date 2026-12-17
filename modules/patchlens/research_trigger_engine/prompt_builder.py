"""Provide only a bounded test profile to the model, without identifiers or raw data."""
PROFILES = {
    "filesystem_log":(["marker","clean","partial"],"Распознавание маркера и неполного журнала."),
    "volume_records":(["patch","clean","partial"],"Различение отметки обновления и неполной записи."),
    "generic_log":(["clean","empty"],"Различение пустой и завершённой записи."),
    "missing_context":(["partial","empty"],"Обработка недостаточных входных данных."),
}


def build(route):
    """Use the route to suggest regression cases from the five built-in fixtures."""
    key=route["profile"]
    codes, hypothesis=PROFILES[key]
    return {"baseline":{"checks":["regression"],"cases":codes.copy()},
            "hypothesis":hypothesis,
            "request":{"task":"Choose built-in log parser tests only","profile":key,
                       "suggested_cases":codes.copy()}}
