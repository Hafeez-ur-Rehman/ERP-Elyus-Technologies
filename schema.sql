Warning: fs was declared with const; use let for reassignable variables.
CREATE TABLE IF NOT EXISTS erp_meta (
  key_name VARCHAR(50) NOT NULL,
  value_text VARCHAR(255) NOT NULL,
  PRIMARY KEY (key_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO erp_meta (key_name, value_text) VALUES ('setup_complete', '0');

CREATE TABLE IF NOT EXISTS erp_branches (
  branch_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  branch_name VARCHAR(120) NOT NULL,
  revision BIGINT UNSIGNED NOT NULL DEFAULT 1,
  data_json JSON NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (branch_id),
  KEY idx_erp_branch_name (branch_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
