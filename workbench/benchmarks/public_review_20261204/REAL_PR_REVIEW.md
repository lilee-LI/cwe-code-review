# 代码缺陷检视意见列表

## 检视概览

- **检视模式**：`MR`（增量 MR Diff 影响锥检视）
- **目标语言**：`java`
- **确认缺陷数量**：`1` 条（已过滤误报/无关存量/未通过锚定项 `0` 条）

## 检视意见总表

| 序号 | 严重级别 | CWE 缺陷分类 | 缺陷定位（文件:代码行） | 简要说明 |
| --- | --- | --- | --- | --- |
| #1 | `MEDIUM` | `CWE-476 (空指针解引用)` | `src/main/java/ca/corbett/snotes/extensions/statistics/charts/MonthChart.java:98` | 空 MonthChart 在用户切换月份/年份筛选时触发 NullPointerException |

---

## 详细检视意见

### 意见 #1：[MEDIUM] 空 MonthChart 在用户切换月份/年份筛选时触发 NullPointerException

#### 1. CWE 缺陷分类
- **主 CWE 分类**：`CWE-476` — 空指针解引用（NULL Pointer Dereference）
- **父级类别**：`CWE-710`
- **因果链条**：`CWE-476`

#### 2. 缺陷定位
- **文件**：`src/main/java/ca/corbett/snotes/extensions/statistics/charts/MonthChart.java`
- **函数 / 方法**：`MonthChart.setFilter`
- **根因代码行**：`L98`–`L105`
- **触发 / 汇点代码行**：`src/main/java/ca/corbett/snotes/extensions/statistics/charts/MonthChart.java:L214`

```text
public void setFilter(Integer year, Integer month) {
        // Check for no-ops and ignore them:
        if (Objects.equals(year, this.yearFilter) && Objects.equals(month, this.monthFilter)) {
            return;
        }
        this.yearFilter = year;
        this.monthFilter = month;
        resetChart();
```

#### 3. 缺陷原因
- **根因机制**：When MonthChart is constructed with an empty allNotes or uniqueYears list, the constructor sets empty = true and calls buildEmptyLayout(), so the ValueCell[6][7] cells array keeps only null elements. StatisticsDialog.buildMonthsTab() still creates monthCombo/yearCombo and attaches listeners that call monthChart.setFilter(). setFilter() never checks the empty flag: because yearFilter/monthFilter start as null, any non-default selection passes the no-op check and calls resetChart(), which dereferences cells[0][0].
- **传播链路**：
  - `source` `src/main/java/ca/corbett/snotes/extensions/statistics/charts/MonthChart.java:L71`：`allNotes.isEmpty() || uniqueYears.isEmpty() -> empty = true; buildEmptyLayout(); cells[][] stays null`
  - `caller` `src/main/java/ca/corbett/snotes/extensions/statistics/StatisticsDialog.java:L205`：`monthCombo.addValueChangedListener(field -> monthFilterChanged())`
  - `caller` `src/main/java/ca/corbett/snotes/extensions/statistics/StatisticsDialog.java:L229`：`monthChart.setFilter(yearFilter, monthFilter)`
  - `missing_guard` `src/main/java/ca/corbett/snotes/extensions/statistics/charts/MonthChart.java:L100`：`no check of the empty flag before resetChart()`
  - `sink` `src/main/java/ca/corbett/snotes/extensions/statistics/charts/MonthChart.java:L214`：`cells[row][col].setBackground(noDataColor) on null element`
- **触发条件 / 示例**：With a note store that has 0 notes, open Statistics dialog -> Months tab (shows "(no data)"), then choose "January" in the Select month combo. monthFilterChanged() calls setFilter(null, 1); Objects.equals(1, null) is false, so resetChart() runs and cells[0][0].setBackground(...) throws NullPointerException on the Swing event thread.
- **潜在影响**：An uncaught NullPointerException on the EDT each time the user changes the month filter on an empty chart; the selection has no effect and an error trace is produced instead of the chart quietly staying in its "(no data)" state.

#### 4. 解决方案
- **修复指导**：Make setFilter() a no-op when the chart is in empty mode (the empty flag is already assigned before the constructor's own setFilter call), so no code path touches the unpopulated cells array.
- **建议补丁**（静态合入校验：`APPLIED_CLEAN`）：

```diff
--- a/src/main/java/ca/corbett/snotes/extensions/statistics/charts/MonthChart.java
+++ b/src/main/java/ca/corbett/snotes/extensions/statistics/charts/MonthChart.java
@@ -98,4 +98,8 @@
     public void setFilter(Integer year, Integer month) {
+        // An empty chart has no cells to populate:
+        if (empty) {
+            return;
+        }
         // Check for no-ops and ignore them:
         if (Objects.equals(year, this.yearFilter) && Objects.equals(month, this.monthFilter)) {
             return;
```
- **注意事项**：No new imports or checked exceptions. The non-empty path is unchanged because empty is false there.
