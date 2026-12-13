-- +goose Up
-- +goose StatementBegin

INSERT INTO privileges (role_id, name) VALUES
  (1, 'deafguard.view'),
  (1, 'deafguard.edit'),
  (2, 'deafguard.view')
  ON CONFLICT DO NOTHING;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DELETE FROM privileges WHERE name IN ('deafguard.view', 'deafguard.edit');

-- +goose StatementEnd
