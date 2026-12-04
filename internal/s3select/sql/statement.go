// Copyright (c) 2015-2021 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package sql

import (
	"errors"
	"fmt"
	"iter"
	"strings"

	"github.com/chainguard-forks/minio/internal/s3select/jstream"
	"github.com/minio/simdjson-go"
)

var errBadLimitSpecified = errors.New("Limit value must be a positive integer")

const (
	baseTableName = "s3object"
)

// SelectStatement is the top level parsed and analyzed structure
type SelectStatement struct {
	selectAST *Select

	// Analysis result of the statement
	selectQProp qProp

	// Result of parsing the limit clause if one is present
	// (otherwise -1)
	limitValue int64

	// Count of rows that have been output.
	outputCount int64

	// Table alias
	tableAlias string
}

// ParseSelectStatement - parses a select query from the given string
// and analyzes it.
func ParseSelectStatement(s string) (stmt SelectStatement, err error) {
	var selectAST Select
	err = SQLParser.ParseString(s, &selectAST)
	if err != nil {
		err = errQueryParseFailure(err)
		return stmt, err
	}

	// Check if select is "SELECT s.* from S3Object s"
	if !selectAST.Expression.All &&
		len(selectAST.Expression.Expressions) == 1 &&
		len(selectAST.Expression.Expressions[0].Expression.And) == 1 &&
		len(selectAST.Expression.Expressions[0].Expression.And[0].Condition) == 1 &&
		selectAST.Expression.Expressions[0].Expression.And[0].Condition[0].Operand != nil &&
		selectAST.Expression.Expressions[0].Expression.And[0].Condition[0].Operand.Operand.Left != nil &&
		selectAST.Expression.Expressions[0].Expression.And[0].Condition[0].Operand.Operand.Left.Left != nil &&
		selectAST.Expression.Expressions[0].Expression.And[0].Condition[0].Operand.Operand.Left.Left.Primary != nil &&
		selectAST.Expression.Expressions[0].Expression.And[0].Condition[0].Operand.Operand.Left.Left.Primary.JPathExpr != nil {
		if selectAST.Expression.Expressions[0].Expression.And[0].Condition[0].Operand.Operand.Left.Left.Primary.JPathExpr.String() == selectAST.From.As+".*" {
			selectAST.Expression.All = true
		}
	}
	stmt.selectAST = &selectAST

	// Check the parsed limit value
	stmt.limitValue, err = parseLimit(selectAST.Limit)
	if err != nil {
		err = errQueryAnalysisFailure(err)
		return stmt, err
	}

	// Analyze where clause
	if selectAST.Where != nil {
		whereQProp := selectAST.Where.analyze(&selectAST)
		if whereQProp.err != nil {
			err = errQueryAnalysisFailure(fmt.Errorf("Where clause error: %w", whereQProp.err))
			return stmt, err
		}

		if whereQProp.isAggregation {
			err = errQueryAnalysisFailure(errors.New("WHERE clause cannot have an aggregation"))
			return stmt, err
		}
	}

	// Validate table name
	err = validateTableName(selectAST.From)
	if err != nil {
		return stmt, err
	}

	// Analyze main select expression
	stmt.selectQProp = selectAST.Expression.analyze(&selectAST)
	err = stmt.selectQProp.err
	if err != nil {
		err = errQueryAnalysisFailure(err)
	}

	// Set table alias
	stmt.tableAlias = selectAST.From.As
	// Remove quotes from column aliases
	if selectAST.Expression != nil {
		for _, exp := range selectAST.Expression.Expressions {
			if strings.HasSuffix(exp.As, "'") && strings.HasPrefix(exp.As, "'") && len(exp.As) >= 2 {
				exp.As = exp.As[1 : len(exp.As)-1]
			}
		}
	}
	return stmt, err
}

func validateTableName(from *TableExpression) error {
	if !strings.EqualFold(from.Table.BaseKey.String(), baseTableName) {
		return errBadTableName(errors.New("table name must be `s3object`"))
	}

	if len(from.Table.PathExpr) > 0 {
		if !from.Table.PathExpr[0].ArrayWildcard {
			return errBadTableName(errors.New("keypath table name is invalid - please check the service documentation"))
		}
	}
	return nil
}

func parseLimit(v *LitValue) (int64, error) {
	switch {
	case v == nil:
		return -1, nil
	case v.Int == nil:
		return -1, errBadLimitSpecified
	default:
		r := int64(*v.Int)
		if r < 0 {
			return -1, errBadLimitSpecified
		}
		return r, nil
	}
}

// EvalFrom evaluates the From clause on the input record, yielding the input
// records it expands to one at a time. It only applies to JSON input data
// format (currently).
//
// A From keypath that resolves to an array produces one record per element.
// The records are yielded one at a time rather than returned as a slice, so
// the per-element record clones are not all held at once and the consumer can
// stop early once the query's LIMIT is reached.
//
// This does not bound memory. The input record is already fully decoded, and
// jsonpathEval builds the whole keypath result (for a wildcard, a slice with
// every matching element) before the first record is yielded, so peak memory
// still grows with the size of the input record and of the keypath result.
func (e *SelectStatement) EvalFrom(format string, input Record) iter.Seq2[*Record, error] {
	return func(yield func(*Record, error) bool) {
		if !e.selectAST.From.HasKeypath() {
			yield(&input, nil)
			return
		}
		_, rawVal := input.Raw()

		if format != "json" {
			yield(nil, errDataSource(errors.New("path not supported")))
			return
		}
		switch rec := rawVal.(type) {
		case jstream.KVS:
			txedRec, _, err := jsonpathEval(e.selectAST.From.Table.PathExpr[1:], rec)
			if err != nil {
				yield(nil, err)
				return
			}

			switch v := txedRec.(type) {
			case jstream.KVS:
				if err = input.Replace(v); err != nil {
					yield(nil, err)
					return
				}
				yield(&input, nil)

			case []any:
				yieldFromArray(input, v, yield)

			default:
				if err = input.Replace(jstream.KVS{jstream.KV{Key: "_1", Value: v}}); err != nil {
					yield(nil, err)
					return
				}
				yield(&input, nil)
			}
		case simdjson.Object:
			txedRec, _, err := jsonpathEval(e.selectAST.From.Table.PathExpr[1:], rec)
			if err != nil {
				yield(nil, err)
				return
			}

			switch v := txedRec.(type) {
			case simdjson.Object:
				if err = input.Replace(v); err != nil {
					yield(nil, err)
					return
				}
				yield(&input, nil)

			case []any:
				yieldFromArray(input, v, yield)

			default:
				input.Reset()
				if input, err = input.Set("_1", &Value{value: v}); err != nil {
					yield(nil, err)
					return
				}
				yield(&input, nil)
			}
		default:
			yield(nil, errDataSource(errors.New("unexpected non JSON input")))
		}
	}
}

// yieldFromArray expands the array produced by a From keypath into one record
// per element, yielding each in turn. Only one cloned record is live at a time
// (the array itself is already in memory, see EvalFrom); the consumer stops the
// iteration (yield returns false) once it has all the records it needs.
//
// The original implementation built the whole slice up front and returned
// (nil, err) if any element could not be turned into a record, emitting no
// records for the input row. That all-or-nothing behavior is preserved here by
// validating every element against a single throwaway record (O(1) memory)
// before yielding any: an element that cannot be replaced surfaces the error
// with no records emitted, exactly as before, while a fully valid array streams
// one record at a time.
func yieldFromArray(input Record, v []any, yield func(*Record, error) bool) {
	if len(v) == 0 {
		return
	}
	probe := input.Clone(nil)
	for _, val := range v {
		if err := probe.Replace(val); err != nil {
			yield(nil, err)
			return
		}
	}
	for _, val := range v {
		tmpRec := input.Clone(nil)
		if err := tmpRec.Replace(val); err != nil {
			yield(nil, err)
			return
		}
		if !yield(&tmpRec, nil) {
			return
		}
	}
}

// IsAggregated returns if the statement involves SQL aggregation
func (e *SelectStatement) IsAggregated() bool {
	return e.selectQProp.isAggregation
}

// AggregateResult - returns the aggregated result after all input
// records have been processed. Applies only to aggregation queries.
func (e *SelectStatement) AggregateResult(output Record) error {
	for i, expr := range e.selectAST.Expression.Expressions {
		v, err := expr.evalNode(nil, e.tableAlias)
		if err != nil {
			return err
		}
		if expr.As != "" {
			output, err = output.Set(expr.As, v)
		} else {
			output, err = output.Set(fmt.Sprintf("_%d", i+1), v)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (e *SelectStatement) isPassingWhereClause(input Record) (bool, error) {
	if e.selectAST.Where == nil {
		return true, nil
	}
	value, err := e.selectAST.Where.evalNode(input, e.tableAlias)
	if err != nil {
		return false, err
	}

	b, ok := value.ToBool()
	if !ok {
		err = fmt.Errorf("WHERE expression did not return bool")
		return false, err
	}

	return b, nil
}

// AggregateRow - aggregates the input record. Applies only to
// aggregation queries.
func (e *SelectStatement) AggregateRow(input Record) error {
	ok, err := e.isPassingWhereClause(input)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}

	for _, expr := range e.selectAST.Expression.Expressions {
		err := expr.aggregateRow(input, e.tableAlias)
		if err != nil {
			return err
		}
	}
	return nil
}

// Eval - evaluates the Select statement for the given record. It
// applies only to non-aggregation queries.
// The function returns whether the statement passed the WHERE clause and should be outputted.
func (e *SelectStatement) Eval(input, output Record) (Record, error) {
	ok, err := e.isPassingWhereClause(input)
	if err != nil || !ok {
		// Either error or row did not pass where clause
		return nil, err
	}

	if e.selectAST.Expression.All {
		// Return the input record for `SELECT * FROM
		// .. WHERE ..`

		// Update count of records output.
		e.outputCount++

		return input.Clone(output), nil
	}

	for i, expr := range e.selectAST.Expression.Expressions {
		v, err := expr.evalNode(input, e.tableAlias)
		if err != nil {
			return nil, err
		}

		// Pick output column names
		if expr.As != "" {
			output, err = output.Set(expr.As, v)
		} else if comp, ok := getLastKeypathComponent(expr.Expression); ok {
			output, err = output.Set(comp, v)
		} else {
			output, err = output.Set(fmt.Sprintf("_%d", i+1), v)
		}
		if err != nil {
			return nil, err
		}
	}

	// Update count of records output.
	e.outputCount++

	return output, nil
}

// LimitReached - returns true if the number of records output has
// reached the value of the `LIMIT` clause.
func (e *SelectStatement) LimitReached() bool {
	if e.limitValue == -1 {
		return false
	}
	return e.outputCount >= e.limitValue
}
