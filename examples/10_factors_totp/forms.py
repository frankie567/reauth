import pydantic


class CredentialsForm(pydantic.BaseModel):
    email: pydantic.EmailStr = pydantic.Field(max_length=320)
    password: str = pydantic.Field(min_length=1, max_length=1024)

    @pydantic.field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.lower()


class SignInForm(CredentialsForm):
    remember_me: bool = False


class CodeForm(pydantic.BaseModel):
    code: str = pydantic.Field(min_length=1, max_length=10)


class RemoveForm(CodeForm):
    password: str = pydantic.Field(min_length=1, max_length=1024)
