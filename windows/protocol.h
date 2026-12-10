#pragma once
#include <nlohmann/json.hpp>
#include <string>
#include <utility>
#include <vector>

namespace srun {
using Fields = std::vector<std::pair<std::string,std::string>>;
std::string Utf8(const std::wstring& text);
std::wstring Wide(const std::string& text);
std::string EncodeForm(const Fields& fields);
Fields LoginFields(const std::string& user, const std::string& password, const std::string& token,
                   const std::string& ac, const nlohmann::json& wireAc, const std::string& ip, const std::string& nas);
}
