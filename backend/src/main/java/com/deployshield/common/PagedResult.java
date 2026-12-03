package com.deployshield.common;

import java.util.List;

public record PagedResult<T>(List<T> items, long totalCount) {
}
