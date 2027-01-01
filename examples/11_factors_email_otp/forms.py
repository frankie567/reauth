import pydantic


class EmailForm(pydantic.BaseModel):
    email: pydantic.EmailStr = pydantic.Field(max_length=320)

    @pydantic.field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.lower()


class CodeForm(pydantic.BaseModel):
    code: str = pydantic.Field(min_length=1, max_length=6)
