#!/usr/bin/env ruby

require "pathname"

root = Pathname.new(__dir__).join("../..").cleanpath
files = Dir[root.join("src/**/*.rs")].reject do |path|
  relative = Pathname.new(path).relative_path_from(root).to_s
  relative.start_with?("src/net/", "src/worker_support/")
end

files.each do |path|
  lines = File.readlines(path)
  seen = {}
  remove = []
  lines.each_with_index do |line, index|
    next unless line.match?(/^\s*(?:pub(?:\([^)]*\))? )?use crate::[^;]+;$/)
    key = line.strip
    if seen.key?(key)
      remove << index
      attribute = index - 1
      while attribute >= 0 && lines[attribute].match?(/^\s*#\[/)
        remove << attribute
        attribute -= 1
      end
    else
      seen[key] = index
    end
  end
  next if remove.empty?
  File.write(path, lines.each_with_index.reject { |_, index| remove.include?(index) }.map(&:first).join)
end
