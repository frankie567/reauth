import typing

import pydantic

Email = typing.Annotated[
    pydantic.EmailStr,
    pydantic.Field(max_length=320),
    pydantic.AfterValidator(str.lower),
]


class CredentialsForm(pydantic.BaseModel):
    email: Email
    password: str = pydantic.Field(min_length=1, max_length=1024)
